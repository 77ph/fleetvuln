"""Acceptance 1 (headless routine through the API), 3 (UI oversight) and 4/5 bits."""
import http.client
import json
import os
import subprocess
import threading
import unittest
import urllib.parse

from helpers import HUMAN, ROOT, TempDir, build_osv_mirror, load_fixtures, make_db

from fleetvuln import auth, config, inventory
from fleetvuln.api.server import make_server
from fleetvuln.db import SYSTEM

COLLECTOR = os.path.join(ROOT, "fleetvuln", "collectors", "collect.sh")
# the files the collector identifies the OS from; a development machine without them is not Linux
RELEASE_FILES = ("/etc/os-release", "/usr/lib/os-release", "/etc/redhat-release", "/etc/debian_version",
                 "/etc/alpine-release", "/etc/SuSE-release")

FAKE_DEBIAN_OUTPUT = "\n".join([
    "#fleetvuln-inventory 1",
    "M\tmachine_id\tabc123",
    "M\thostname\tlegacy-app",
    "M\taddresses\t192.0.2.5 192.0.2.6",
    "M\tos.id\tdebian", "M\tos.version_id\t12", "M\tos.pretty\tDebian GNU/Linux 12 (bookworm)",
    "M\tkernel.release\t6.1.0-28-amd64", "M\tkernel.version\t#1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1",
    "P\tdeb\tlibssl3\t3.0.7-1+deb12u9\topenssl\tamd64",
    "P\tdeb\topenssh-server\t1:9.2p1-2+deb12u2\topenssh\tamd64",
    "P\tdeb\tlinux-image-6.1.0-28-amd64\t6.1.119-1\tlinux-signed-amd64 (6.1.119+1)\tamd64",
    "B\topenssl\t/usr/local/ssl/bin/openssl\t-\tOpenSSL 3.0.7 1 Nov 2022 (Library: OpenSSL 3.0.7 1 Nov 2022) || ",
    "B\tnginx\t/opt/nginx/sbin/nginx\t-\tnginx version: nginx/1.24.0 || ",
    "W\tsomething odd but harmless",
]) + "\n"


class APITest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = TempDir()
        cls.tmp = cls._td.__enter__()
        cls.db = make_db(cls.tmp)
        load_fixtures(cls.db, cls.tmp)
        config.apply(cls.db, {"feeds": {"osv": {"enabled": False}, "nvd": {"enabled": False}, "kev": {"enabled": False},
                                        "local": {"enabled": False}},
                              "hosts": [{"id": "legacy-app", "labels": {"exposure": "internet", "role": "app"},
                                         "groups": ["dmz"]}],
                              "policy": {"defaults": {"min_severity": "medium"}}}, HUMAN)
        cls.agent = auth.create_token(cls.db, "agent", ["agent"], "ai", SYSTEM)
        cls.admin = auth.create_token(cls.db, "admin", ["admin"], "human", SYSTEM)
        cls.ro = auth.create_token(cls.db, "ro", ["read"], "human", SYSTEM)
        cls.push = auth.create_token(cls.db, "push", ["inventory"], "system", SYSTEM)
        cls.srv = make_server(cls.db, cls.tmp, "127.0.0.1:0")
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls._td.__exit__()

    def call(self, method, path, body=None, token=None, headers=None, raw=False):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        h = dict(headers or {})
        if token:
            h["Authorization"] = f"Bearer {token}"
        data = body if isinstance(body, (bytes, str)) or body is None else json.dumps(body)
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        payload = r.read()
        c.close()
        if raw:
            return r, payload
        return r.status, (json.loads(payload) if payload and r.getheader("Content-Type", "").startswith("application/json") else payload)

    def test_1_headless_routine(self):
        # push-mode collector submits inventory with an inventory-only token
        st, res = self.call("POST", "/api/v1/inventory", FAKE_DEBIAN_OUTPUT, self.push, {"Content-Type": "text/plain"})
        self.assertEqual(st, 200, res)
        self.assertEqual(res["host_id"], "legacy-app")
        # ... which cannot read anything
        st, res = self.call("GET", "/api/v1/findings", token=self.push)
        self.assertEqual(st, 403)
        self.assertEqual(res["error"]["code"], "forbidden")
        # the agent runs a cycle and reads the briefing
        st, res = self.call("POST", "/api/v1/cycles", {"wait": True, "feeds": False}, self.agent)
        self.assertEqual(st, 200, res)
        self.assertEqual(res["status"], "ok")
        st, b = self.call("GET", "/api/v1/briefing?since=0", token=self.agent)
        self.assertEqual(st, 200)
        units = b["needs_decision"]
        self.assertEqual(b["summary"]["needs_decision"], len(units))  # decisions, not finding rows
        self.assertGreaterEqual(b["summary"]["needs_decision_findings"], len(units))
        targets = {(u["action"], u["target"]) for u in units}
        self.assertIn(("rebuild-or-upgrade-upstream", "openssl"), targets, units)
        self.assertIn(("upgrade-package", "openssh"), targets)
        self.assertNotIn(("upgrade-package", "openssl"), targets, "deb12u9 is backport-fixed")
        self.assertTrue(b["escalations"], "KEV on an internet host escalates per policy")
        # delta: nothing new after the cursor
        cur = b["cursor"]["next"]
        st, d = self.call("GET", f"/api/v1/findings?since_seq={cur}", token=self.agent)
        self.assertEqual(d["items"], [])
        # triage with rationale, idempotently
        st, fl = self.call("GET", "/api/v1/findings?vuln=CVE-2099-0002&host=legacy-app", token=self.agent)
        fid = fl["items"][0]["id"]
        body = {"applicability": "applicable", "rationale": {"checks": [
            {"check": "sshd listening on 0.0.0.0:22", "result": "yes", "evidence": "ss -ltn"}],
            "conclusion": "exposed sshd, patch"}, "next_state": "action-decided"}
        st1, r1 = self.call("POST", f"/api/v1/findings/{fid}/triage", body, self.agent, {"Idempotency-Key": "k1"})
        st2, r2 = self.call("POST", f"/api/v1/findings/{fid}/triage", body, self.agent, {"Idempotency-Key": "k1"})
        self.assertEqual((st1, st2), (200, 200))
        self.assertEqual(r1, r2)
        self.assertEqual(r1["state"], "action-decided")
        st, r3 = self.call("POST", f"/api/v1/findings/{fid}/triage", dict(body, next_state="deferred"), self.agent,
                           {"Idempotency-Key": "k1"})
        self.assertEqual(st, 409)
        # structured error for an invalid transition
        st, err = self.call("POST", f"/api/v1/findings/{fid}/transition", {"state": "closed", "reason": "x"}, self.agent)
        self.assertEqual(st, 409)
        self.assertEqual(err["error"]["code"], "invalid_transition")
        self.assertIn("allowed", err["error"]["details"])
        # explanation and audit trail for the finding (acceptance 5)
        st, f = self.call("GET", f"/api/v1/findings/{fid}", token=self.ro)
        self.assertEqual(f["explanation"]["rule"], "distro fixed-in comparison (backport-aware)")
        actions = [h["action"] for h in f["history"]]
        self.assertIn("finding.create", actions)
        self.assertIn("finding.triage", actions)
        self.assertEqual({h["actor_kind"] for h in f["history"]}, {"system", "ai"})
        # explain also covers 'not affected'
        st, ex = self.call("GET", "/api/v1/explain?host=192.0.2.5&vuln=CVE-2099-0001", token=self.ro)
        verdicts = {e["component"]["key"]: e["explanation"]["verdict"] for e in ex["evaluations"]}
        self.assertEqual(verdicts["package:deb:libssl3:amd64"], "not-affected")
        # agent declares a hand-built binary it found; it survives the next collector run
        st, res = self.call("POST", "/api/v1/hosts/legacy-app/components",
                            {"components": [{"name": "redis", "version": "6.0.5", "path": "/srv/redis/bin/redis-server"}]},
                            self.agent)
        self.assertEqual(st, 200, res)
        self.call("POST", "/api/v1/inventory", FAKE_DEBIAN_OUTPUT, self.push)
        st, comps = self.call("GET", "/api/v1/hosts/legacy-app/components?class=source-build", token=self.ro)
        self.assertIn("redis", {c["name"] for c in comps["items"]})

    def test_2_auth_and_errors(self):
        st, res = self.call("GET", "/api/v1/findings")
        self.assertEqual(st, 401)
        self.assertEqual(res["error"]["code"], "unauthorized")
        st, res = self.call("PUT", "/api/v1/policy", {"policy": {}, "reason": "x"}, self.agent)
        self.assertEqual(st, 403)
        st, res = self.call("PUT", "/api/v1/policy", {"policy": {"defaults": {"min_severity": "huge"}}, "reason": "x"}, self.admin)
        self.assertEqual(st, 422)
        self.assertEqual(res["error"]["code"], "invalid_policy")
        st, res = self.call("GET", "/api/v1/nope", token=self.ro)
        self.assertEqual(st, 404)
        st, res = self.call("GET", "/api/v1/health")
        self.assertEqual(res["status"], "ok")

    def test_3_openapi_and_pagination(self):
        st, spec = self.call("GET", "/api/v1/openapi.json")
        self.assertEqual(spec["openapi"], "3.1.0")
        for p in ("/api/v1/briefing", "/api/v1/findings/{finding_id}/triage", "/api/v1/inventory", "/api/v1/changes"):
            self.assertIn(p, spec["paths"])
        st, page1 = self.call("GET", "/api/v1/vulns?limit=2", token=self.ro)
        self.assertEqual(len(page1["items"]), 2)
        st, page2 = self.call("GET", "/api/v1/vulns?limit=2&cursor=" + page1["next_cursor"], token=self.ro)
        self.assertFalse({v["id"] for v in page1["items"]} & {v["id"] for v in page2["items"]})
        st, ch = self.call("GET", "/api/v1/changes?since=0", token=self.ro)
        self.assertIn("findings", ch)

    def test_4_ui_oversight(self):
        r, body = self.call("GET", "/ui", raw=True)
        self.assertEqual(r.status, 302)
        r, body = self.call("POST", "/ui/login", urllib.parse.urlencode({"token": self.admin}), raw=True,
                            headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(r.status, 303)
        cookie = r.getheader("Set-Cookie").split(";")[0]
        self.assertIn("HttpOnly", r.getheader("Set-Cookie"))
        for page in ("/ui", "/ui/hosts", "/ui/findings?open=1", "/ui/coverage", "/ui/policy", "/ui/audit",
                     "/ui/hosts/legacy-app"):
            r, body = self.call("GET", page, raw=True, headers={"Cookie": cookie})
            self.assertEqual(r.status, 200, page)
            self.assertIn(b"fleetvuln", body)
        self.assertEqual(r.getheader("X-Frame-Options"), "DENY")
        # form posts without the CSRF token are refused
        r, body = self.call("POST", "/ui/policy", "policy=%7B%7D&reason=x", raw=True,
                            headers={"Cookie": cookie, "Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(r.status, 403)

    def test_6_compact_output_and_stats(self):
        # data comes from test_1 (inventory pushed, cycle run)
        st, all_ = self.call("GET", "/api/v1/findings?limit=1000&full=false", token=self.ro)
        self.assertEqual(st, 200)
        n = len(all_["items"])
        self.assertGreater(n, 0)
        # grouped counts add up to the total and match a manual count
        st, s = self.call("GET", "/api/v1/findings/stats?by=class,verdict", token=self.ro)
        self.assertEqual(st, 200, s)
        self.assertEqual(s["total"], n)
        self.assertEqual(sum(g["count"] for g in s["groups"]), n)
        manual = {}
        for f in all_["items"]:
            k = (f["component_key"].split(":", 1)[0], f["verdict"])
            manual[k] = manual.get(k, 0) + 1
        self.assertEqual({(g["class"], g["verdict"]): g["count"] for g in s["groups"]}, manual)
        # filters are shared with /findings
        st, s2 = self.call("GET", "/api/v1/findings/stats?by=host&vuln=CVE-2099-0002", token=self.ro)
        st, f2 = self.call("GET", "/api/v1/findings?vuln=CVE-2099-0002&full=false", token=self.ro)
        self.assertEqual(s2["total"], len(f2["items"]))
        # dimensions come from an allow-list; the label key is validated
        for q in ("by=nope", "by=", "by=verdict&label=a')||1:x", "by=a,b,c,d,e"):
            st, e = self.call("GET", "/api/v1/findings/stats?" + q, token=self.ro)
            self.assertEqual(st, 400, q)
        st, _ = self.call("GET", "/api/v1/findings/stats?by=verdict", token=self.push)
        self.assertEqual(st, 403)
        # top truncates and says so
        st, s3 = self.call("GET", "/api/v1/findings/stats?by=vuln&top=1", token=self.ro)
        self.assertEqual(len(s3["groups"]), 1)
        self.assertEqual(s3["truncated"], s["total"] > s3["groups"][0]["count"])
        # fields: compact list items
        st, f3 = self.call("GET", "/api/v1/findings?fields=id,vuln_id&limit=3", token=self.ro)
        self.assertTrue(all(set(i) == {"id", "vuln_id"} for i in f3["items"]))
        # compact briefing: same summary, much smaller
        st, full = self.call("GET", "/api/v1/briefing?since=0", token=self.ro)
        st, comp = self.call("GET", "/api/v1/briefing?since=0&compact=true", token=self.ro)
        self.assertEqual(comp["summary"], full["summary"])
        self.assertEqual(len(comp["needs_decision"]), len(full["needs_decision"]))
        self.assertNotIn("finding_ids", comp["needs_decision"][0])
        self.assertLess(len(json.dumps(comp)), len(json.dumps(full)))

    def test_7_cli_compact_and_stats(self):
        import contextlib
        import io
        from fleetvuln import cli

        def run(*argv):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                cli.main(["--home", self.tmp, *argv])
            return buf.getvalue()
        api = self.call("GET", "/api/v1/findings/stats?by=class&open=true", token=self.ro)[1]
        out = json.loads(run("stats", "--by", "class", "--open", "--json"))  # --json after the subcommand
        self.assertEqual(out, api)
        self.assertEqual(json.loads(run("--json", "stats", "--by", "class", "--open")), api)
        rows = json.loads(run("findings", "--json", "--fields", "id,class,weak_evidence,via", "--limit", "5"))
        self.assertTrue(rows and all(set(r) == {"id", "class", "weak_evidence", "via"} for r in rows))
        b = json.loads(run("briefing", "--json", "--compact", "--since", "0"))
        self.assertTrue(b["compact"])
        with self.assertRaises(SystemExit):
            run("findings", "--fields", "id;DROP")

    def test_5_export_roundtrip(self):
        st, doc = self.call("GET", "/api/v1/export", token=self.ro)
        self.assertEqual(doc["format"], "fleetvuln-export/1")
        self.assertTrue(doc["hosts"])
        with TempDir() as t2:
            db2 = make_db(t2)
            from fleetvuln.portability import import_all
            stats = import_all(db2, doc, HUMAN)
            self.assertEqual(stats["hosts"], len(doc["hosts"]))
            self.assertEqual(db2.one("SELECT COUNT(*) FROM findings")[0], len(doc["findings"]))


class CycleTest(unittest.TestCase):
    def test_osv_mirror_delta_and_lock(self):
        import fcntl
        from fleetvuln import inventory
        from fleetvuln.cycle import run_cycle
        with TempDir() as tmp:
            db = make_db(tmp)
            mirror = build_osv_mirror(os.path.join(tmp, "mirror"))
            config.apply(db, {"feeds": {"osv": {"base_url": mirror}, "nvd": {"enabled": False}, "kev": {"enabled": False},
                                        "offline": True}}, HUMAN)
            inventory.ingest(db, {"host": {"hostname": "h"}, "os": {"id": "debian", "version_id": "12"},
                                  "components": [{"class": "package", "pkg_type": "deb", "name": "libssl3",
                                                  "version": "3.0.7-1+deb12u1", "source_name": "openssl"}]}, HUMAN)
            r = run_cycle(db, tmp, log=lambda *a: None)
            self.assertEqual(r["status"], "ok", r["errors"])
            self.assertEqual(r["stats"]["feeds"]["osv"]["Debian"]["mode"], "full")
            self.assertEqual(db.one("SELECT verdict FROM findings WHERE vuln_id='CVE-2099-0001'")[0], "affected")
            r = run_cycle(db, tmp, log=lambda *a: None)
            self.assertEqual(r["stats"]["feeds"]["osv"]["Debian"]["mode"], "delta")
            self.assertEqual(r["stats"]["feeds"]["osv"]["Debian"]["fetched"], 0)
            # overlapping run is skipped, state untouched
            with open(os.path.join(tmp, "cycle.lock"), "a+") as lf:
                fcntl.flock(lf, fcntl.LOCK_EX)
                self.assertEqual(run_cycle(db, tmp, log=lambda *a: None)["status"], "skipped")

    def test_notifications_dedupe(self):
        from fleetvuln import notify
        with TempDir() as tmp:
            db = make_db(tmp)
            out = os.path.join(tmp, "notified.log")
            cfg = {"notify": {"log": {"type": "command", "argv": ["sh", "-c", f"cat >> {out}; echo >> {out}"]}}}
            ev = [{"type": "escalation", "dedupe_key": "escalation:1", "title": "t"}]
            notify.dispatch(db, cfg, ev, log=lambda *a: None)
            notify.dispatch(db, cfg, ev, log=lambda *a: None)
            with open(out) as f:
                self.assertEqual(len([ln for ln in f.read().splitlines() if ln.strip()]), 1)


    def test_cycle_notifies_every_open_escalation_once(self):
        """All open escalations go out, not only the briefing's capped list; then nothing is re-sent."""
        from fleetvuln import briefing
        from fleetvuln.cycle import run_cycle
        from fleetvuln.findings import Findings
        with TempDir() as tmp:
            db = make_db(tmp)
            out = os.path.join(tmp, "notified.log")
            config.apply(db, {"feeds": {"offline": True, "osv": {"enabled": False}, "nvd": {"enabled": False},
                                        "kev": {"enabled": False}},
                              "notify": {"sink": {"type": "command", "events": ["escalation"],
                                                  "argv": ["sh", "-c", f"cat >> {out}; echo >> {out}"]}}}, HUMAN)
            n = briefing.LIST_LIMIT + 7
            fs = Findings(db)
            for i in range(n):
                fs.raise_escalation(HUMAN, f"decision {i} on syn-{i}.example.internal", "needs the owner")
            r = run_cycle(db, tmp, feeds=False, log=lambda *a: None)
            self.assertEqual(r["stats"]["notify"], {"channels": 1, "events": n, "sent": n, "failed": 0, "deferred": 0})
            r = run_cycle(db, tmp, feeds=False, log=lambda *a: None)
            self.assertEqual(r["stats"]["notify"]["sent"], 0)
            with open(out) as f:
                self.assertEqual(len([ln for ln in f.read().splitlines() if ln.strip()]), n)

    def test_notify_stats_say_whether_a_channel_exists(self):
        from fleetvuln import notify
        with TempDir() as tmp:
            db = make_db(tmp)
            ev = [{"type": "escalation", "dedupe_key": "escalation:1", "title": "t"}]
            self.assertEqual(notify.dispatch(db, {"notify": {}}, ev)["channels"], 0)
            off = {"notify": {"x": {"type": "command", "argv": ["true"], "enabled": False}}}
            self.assertEqual(notify.dispatch(db, off, ev), {"channels": 0, "events": 1, "sent": 0, "failed": 0,
                                                            "deferred": 0})
            on = {"notify": {"x": {"type": "command", "argv": ["true"]}}}
            self.assertEqual(notify.dispatch(db, on, [])["channels"], 1)

class CollectorTest(unittest.TestCase):
    def test_collector_runs_and_parses(self):
        from fleetvuln.inventory import parse_collector_output
        for shell in ("sh", "dash", "busybox"):
            cmd = [shell, "sh", COLLECTOR] if shell == "busybox" else [shell, COLLECTOR]
            try:
                out = subprocess.run(cmd, capture_output=True, timeout=300, env=dict(os.environ, FV_PROBES="0")).stdout.decode()
            except FileNotFoundError:
                continue
            m = parse_collector_output(out)
            if any(os.access(f, os.R_OK) for f in RELEASE_FILES):
                self.assertTrue(m["os"]["id"], shell)
            else:  # not Linux (macOS, a BSD): the collector must say so, not guess (#41)
                self.assertFalse(m["os"]["id"], shell)
                self.assertIn("unknown OS", out, shell)
            self.assertTrue(m["kernel"]["release"], shell)

    def test_probe_table_matches_known_components(self):
        from fleetvuln.inventory import KNOWN
        with open(COLLECTOR) as fh:
            text = fh.read()
        block = text.split("PROBES='", 1)[1].split("'", 1)[0]
        for line in block.strip().splitlines():
            key, binary, args = line.split("|")
            self.assertIn(key, KNOWN, key)
            self.assertEqual(KNOWN[key]["probe"], f"{binary} {args}".strip(), key)

    def test_legacy_redhat_release_parsing(self):
        from fleetvuln.inventory import resolve_distro
        d = resolve_distro("centos", "6.10")
        self.assertTrue(d["eol"])
        self.assertEqual(d["lineage"], "rhel")
        self.assertEqual(resolve_distro("debian", "6.0")["ecosystems"][0], "Debian:6.0")
        self.assertEqual(resolve_distro("alpine", "3.20.3")["ecosystems"], ["Alpine:v3.20"])


class ConfigTest(unittest.TestCase):
    @unittest.skipIf(config.tomllib is None, "TOML config needs Python 3.11+")
    def test_example_config_applies_and_roundtrips(self):
        with TempDir() as tmp:
            db = make_db(tmp)
            doc = config.read_file(os.path.join(ROOT, "examples", "fleet.toml"))
            config.apply(db, doc, HUMAN)
            exp = config.export(db)
            self.assertEqual(exp["policy"], doc["policy"])
            self.assertEqual({h["id"] for h in exp["hosts"]}, {h["id"] for h in doc["hosts"]})
            # apply(export()) changes nothing: no host looks changed, so no host is re-correlated in full
            seqs = {r["id"]: r["seq"] for r in db.q("SELECT id, seq FROM hosts")}
            comps = [dict(r) for r in db.q("SELECT host_id, key, detection, version, cpe FROM components ORDER BY id")]
            config.apply(db, json.loads(json.dumps(exp)), HUMAN)
            self.assertEqual({r["id"]: r["seq"] for r in db.q("SELECT id, seq FROM hosts")}, seqs)
            self.assertEqual([dict(r) for r in db.q("SELECT host_id, key, detection, version, cpe FROM components"
                                                    " ORDER BY id")], comps)
            self.assertEqual(config.export(db), exp)
            self.assertIsNone(config.policy_drift(db))
            # a host that registered itself by reporting (no reachability, no labels) and was never declared:
            # export -> edit an unrelated section -> apply must not mark it changed either
            inventory.ingest(db, inventory.parse_inventory_text(FAKE_DEBIAN_OUTPUT.replace("legacy-app", "self-reg")),
                             HUMAN, host_id="self-reg")
            before = db.one("SELECT seq FROM hosts WHERE id='self-reg'")["seq"]
            exp = config.export(db)
            exp.setdefault("feeds", {}).setdefault("epss", {})["url"] = "file:///srv/epss_scores-current.csv.gz"
            res = config.apply(db, json.loads(json.dumps(exp)), HUMAN)
            self.assertEqual(res["sections"], ["feeds"])
            self.assertFalse(res["policy"])
            self.assertEqual(db.one("SELECT seq FROM hosts WHERE id='self-reg'")["seq"], before)
            db.set_config("policy", {"defaults": {"min_severity": "low"}}, HUMAN, "test")
            self.assertIsNotNone(config.policy_drift(db))
            # secrets never reach the audit trail
            trail = " ".join(r["after"] or "" for r in db.q("SELECT after FROM audit WHERE action='config.set'"))
            self.assertNotIn("s3cr3t", trail)


if __name__ == "__main__":
    unittest.main()
