"""MCP server: protocol, tool/route mapping, scopes, pseudonyms."""
import io
import json
import os
import subprocess
import sys
import unittest

from helpers import HUMAN, ROOT, TempDir, load_fixtures, make_db
from test_api import FAKE_DEBIAN_OUTPUT

from fleetvuln import auth, config, inventory, mcp
from fleetvuln.api.server import ROUTES
from fleetvuln.cycle import run_cycle
from fleetvuln.db import SYSTEM

REAL = ("legacy-app", "192.0.2.5", "192.0.2.6", "abc123", "opsuser")
INVENTORY = FAKE_DEBIAN_OUTPUT.replace("M\thostname\t", "M\tcollector.user\topsuser\nM\thostname\t", 1)


class MCPTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = TempDir()
        cls.tmp = cls._td.__enter__()
        cls.db = make_db(cls.tmp)
        load_fixtures(cls.db, cls.tmp)
        config.apply(cls.db, {"feeds": {"osv": {"enabled": False}, "nvd": {"enabled": False},
                                        "kev": {"enabled": False}, "local": {"enabled": False}},
                              "hosts": [{"id": "legacy-app", "labels": {"exposure": "internet"},
                                         "reachability": {"method": "ssh", "target": "audit@192.0.2.5"}}]}, HUMAN)
        inventory.ingest(cls.db, inventory.parse_inventory_text(INVENTORY), HUMAN, host_id="legacy-app")
        run_cycle(cls.db, cls.tmp, feeds=False, log=lambda m: None)
        cls.ro = auth.create_token(cls.db, "mcp-ro", ["read"], "ai", SYSTEM)
        cls.agent = auth.create_token(cls.db, "mcp-agent", ["read", "agent"], "ai", SYSTEM)
        cls.admin = auth.create_token(cls.db, "mcp-admin", ["admin", "read", "agent"], "human", SYSTEM)

    @classmethod
    def tearDownClass(cls):
        cls._td.__exit__()

    def srv(self, token=None, **kw):
        return mcp.MCPServer(self.db, self.tmp, token or self.ro, log=lambda m: None, **kw)

    def call(self, srv, name, **args):
        r = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})
        res = r["result"]
        return res["isError"], json.loads(res["content"][0]["text"])

    def test_protocol(self):
        s = self.srv()
        r = s.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                      "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t"}}})
        self.assertEqual(r["result"]["protocolVersion"], "2025-03-26")
        self.assertIn("tools", r["result"]["capabilities"])
        self.assertIn("third-party", r["result"]["instructions"].lower())
        r = s.handle({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}})
        self.assertEqual(r["result"]["protocolVersion"], mcp.PROTOCOL_VERSIONS[0])
        self.assertIsNone(s.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        self.assertEqual(s.handle({"jsonrpc": "2.0", "id": 3, "method": "ping"})["result"], {})
        self.assertEqual(s.handle({"jsonrpc": "2.0", "id": 4, "method": "nope"})["error"]["code"], -32601)
        self.assertEqual(s.handle({"id": 5, "method": "ping"})["error"]["code"], -32600)
        self.assertEqual(s.handle({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": []})["error"]["code"],
                         -32602)
        out = io.StringIO()
        s.serve(io.StringIO('{"jsonrpc":"2.0","id":1,"method":"ping"}\nnot json\n\n'
                            '{"jsonrpc":"2.0","method":"notifications/initialized"}\n'), out)
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(json.loads(lines[1])["error"]["code"], -32700)

    def test_tools_map_to_routes_and_never_admin(self):
        for t in mcp.TOOLS:
            path = t["path"]
            for k in ("finding_id", "mitigation_id", "escalation_id"):
                path = path.replace("{" + k + "}", "1")
            path = path.replace("{host_id}", "h").replace("{vuln_id}", "CVE-2099-0001").replace("{name}", "osv")
            r = [r for r in ROUTES if r["method"] == t["method"] and r["rx"].match(path)]
            self.assertTrue(r, t["name"])
            self.assertEqual(r[0]["scope"], t["scope"], t["name"])
            self.assertIn(t["scope"], ("read", "agent"), t["name"])
            self.assertEqual(t["read_only"], t["method"] == "GET", t["name"])
        ro = {t["name"] for t in mcp.tool_listing(False)}
        rw = {t["name"] for t in mcp.tool_listing(True)}
        self.assertIn("briefing", ro)
        self.assertNotIn("triage", ro)
        self.assertIn("triage", rw)
        for t in mcp.tool_listing(True):
            self.assertFalse(t["inputSchema"]["additionalProperties"])

    def test_pseudonyms_hide_host_identity(self):
        s = self.srv()
        texts = []
        for name, args in (("briefing", {}), ("list_findings", {"full": True}), ("list_hosts", {}),
                           ("findings_stats", {"by": "host"}), ("coverage", {}), ("audit", {}),
                           ("get_host", {"host_id": "legacy-app"})):
            err, body = self.call(s, name, **args)
            self.assertFalse(err, (name, body))
            texts.append(json.dumps(body))
        blob = "\n".join(texts)
        for real in REAL:
            self.assertNotIn(real, blob)
        alias = mcp.Pseudonyms(self.db).alias("host", "legacy-app")
        self.assertIn(alias, blob)
        self.assertNotIn("audit@", blob)  # reachability withheld
        # stable across calls and usable as an argument
        err, st = self.call(s, "findings_stats", by="host")
        self.assertEqual(st["groups"][0]["host"], alias)
        err, fl = self.call(s, "list_findings", host=alias, fields="id,host_id,vuln_id")
        self.assertTrue(fl["items"])
        self.assertTrue(all(i["host_id"] == alias for i in fl["items"]))
        err, ex = self.call(s, "explain", host=alias, vuln=fl["items"][0]["vuln_id"])
        self.assertFalse(err, ex)
        self.assertEqual(mcp.Pseudonyms(self.db).resolve(alias), "legacy-app")
        addr = mcp.Pseudonyms(self.db).alias("addr", "192.0.2.5")
        self.assertEqual(mcp.Pseudonyms(self.db).resolve(addr), "192.0.2.5")
        user = mcp.Pseudonyms(self.db).alias("user", "opsuser")
        self.assertIn(user, blob)  # the account the collector ran as
        self.assertEqual(mcp.Pseudonyms(self.db).resolve(user), "opsuser")
        # opt-out for a local model
        err, h = self.call(self.srv(pseudonymize=False), "list_hosts")
        self.assertIn("legacy-app", json.dumps(h))

    def test_fields_projection(self):
        s = self.srv()
        want = {"id", "class", "weak_evidence", "via", "host_id"}
        for fields in ("id,class,weak_evidence,via,host_id", ["id", "class", "weak_evidence", "via", "host_id"]):
            err, fl = self.call(s, "list_findings", fields=fields, limit=5)
            self.assertFalse(err, fl)
            self.assertTrue(fl["items"])
            for i in fl["items"]:
                self.assertEqual(set(i), want)
                self.assertTrue(i["host_id"].startswith("host-"))
        err, st = self.call(s, "findings_stats", by=["class", "verdict"])
        self.assertEqual(st["by"], ["class", "verdict"])
        # without fields, items keep their usual keys
        err, fl = self.call(s, "list_findings", limit=1)
        self.assertNotIn("class", fl["items"][0])

    def test_write_tools_need_flag_and_scope(self):
        err, body = self.call(self.srv(), "transition", finding_id=1, state="triaged", reason="x")
        self.assertTrue(err)
        self.assertEqual(body["error"]["code"], "unknown_tool")
        err, body = self.call(self.srv(allow_write=True), "transition", finding_id=1, state="triaged", reason="x")
        self.assertTrue(err)
        self.assertEqual(body["error"]["code"], "forbidden")
        # no admin capability through MCP even with an admin token
        names = {t["name"] for t in mcp.tool_listing(True)}
        for admin_only in ("set_policy", "put_config", "delete_host", "import", "update_host"):
            self.assertNotIn(admin_only, names)

    def test_write_with_agent_token_is_audited_with_real_ids(self):
        s = self.srv(self.agent, allow_write=True)
        alias = mcp.Pseudonyms(self.db).alias("host", "legacy-app")
        err, fl = self.call(s, "list_findings", host=alias, state="new", fields="id")
        fid = fl["items"][0]["id"]
        err, r = self.call(s, "triage", finding_id=fid, applicability="applicable",
                           rationale={"checks": [{"check": f"service exposed on {alias}", "result": "yes",
                                                  "evidence": "ss -ltn"}], "conclusion": "patch"})
        self.assertFalse(err, r)
        a = self.db.one("SELECT actor, actor_kind, after FROM audit WHERE object_type='finding' AND object_id=?"
                        " ORDER BY seq DESC LIMIT 1", (str(fid),))
        self.assertEqual((a["actor"], a["actor_kind"]), ("mcp-agent", "ai"))
        rationale = self.db.one("SELECT rationale FROM findings WHERE id=?", (fid,))["rationale"]
        self.assertIn("legacy-app", rationale)  # stored with the real id, shown to the model as the pseudonym
        self.assertNotIn(alias, rationale)
        err, f = self.call(s, "get_finding", finding_id=fid)
        self.assertIn(alias, json.dumps(f))
        self.assertNotIn("legacy-app", json.dumps(f))

    def test_argument_validation_and_size_cap(self):
        s = self.srv()
        err, b = self.call(s, "list_findings", bogus=1)
        self.assertEqual((err, b["error"]["code"]), (True, "invalid_arguments"))
        err, b = self.call(s, "explain", host="x")
        self.assertEqual((err, b["error"]["code"]), (True, "invalid_arguments"))
        err, b = self.call(s, "findings_stats", by="nope")
        self.assertEqual((err, b["error"]["code"]), (True, "invalid_parameter"))
        err, b = self.call(s, "get_finding", finding_id=999999)
        self.assertEqual((err, b["error"]["code"]), (True, "not_found"))
        old = mcp.MAX_RESULT_CHARS
        mcp.MAX_RESULT_CHARS = 100
        try:
            err, b = self.call(s, "list_findings", full=True)
            self.assertEqual(b["error"]["code"], "result_too_large")
        finally:
            mcp.MAX_RESULT_CHARS = old

    def test_bad_token_and_cli_stdio(self):
        with self.assertRaises(SystemExit):
            mcp.MCPServer(self.db, self.tmp, "not-a-token")
        env = dict(os.environ, FLEETVULN_TOKEN=self.ro, PYTHONPATH=ROOT)
        msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "briefing", "arguments": {}}}]
        p = subprocess.run([sys.executable, "-m", "fleetvuln", "--home", self.tmp, "mcp"], env=env, cwd=ROOT,
                           input="".join(json.dumps(m) + "\n" for m in msgs), capture_output=True, text=True,
                           timeout=60)
        out = [json.loads(line) for line in p.stdout.splitlines()]  # stdout is protocol only
        self.assertEqual([m["id"] for m in out], [1, 2, 3], p.stderr)
        self.assertFalse(out[2]["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
