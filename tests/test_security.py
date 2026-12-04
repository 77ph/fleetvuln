"""Regression tests for the security review: each test is one attack that must stay closed."""
import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from test_api import FAKE_DEBIAN_OUTPUT  # noqa: E402

from fleetvuln import auth, config  # noqa: E402
from fleetvuln.api.server import make_server  # noqa: E402
from fleetvuln.collect import ReachabilityError, ssh_collect, validate_reachability  # noqa: E402
from fleetvuln.db import SYSTEM, Database, dumps, redact  # noqa: E402
from fleetvuln.inventory import InventoryError, parse_collector_output, parse_inventory_text  # noqa: E402


class ServerSecurityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory()
        cls.tmp = cls._td.name
        cls.db = Database(os.path.join(cls.tmp, "fv.db"))
        config.apply(cls.db, {"feeds": {k: {"enabled": False} for k in ("osv", "nvd", "kev", "local")},
                              "hosts": [{"id": "victim", "reachability": {"method": "ssh", "target": "victim.example.internal"}}]},
                     SYSTEM)
        cls.agent = auth.create_token(cls.db, "agent", ["agent"], "ai", SYSTEM)
        cls.admin = auth.create_token(cls.db, "admin", ["admin"], "human", SYSTEM)
        cls.push_a = auth.create_token(cls.db, "push-a", ["inventory"], "system", SYSTEM, host="host-a")
        cls.push_new = auth.create_token(cls.db, "push-new", ["inventory"], "system", SYSTEM)
        cls.srv = make_server(cls.db, cls.tmp, "127.0.0.1:0")
        cls.srv.RequestHandlerClass.timeout = 2
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls._td.cleanup()

    def call(self, method, path, body=None, token=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        h = dict(headers or {})
        if token:
            h["Authorization"] = f"Bearer {token}"
        data = body if isinstance(body, (bytes, str)) or body is None else json.dumps(body)
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        raw = r.read()
        c.close()
        try:
            return r.status, json.loads(raw)
        except ValueError:
            return r.status, raw

    def raw(self, data: bytes, wait=5.0) -> bytes:
        s = socket.create_connection(("127.0.0.1", self.port), timeout=wait)
        s.sendall(data)
        out = b""
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                out += chunk
        except socket.timeout:
            out += b"<timeout>"
        s.close()
        return out

    # --- ssh option injection (agent token -> command execution on the server)
    def test_reachability_option_injection_refused(self):
        for target in ("-oProxyCommand=touch /tmp/pwn", "x -oProxyCommand=id", "a;id", "$(id)", "a b"):
            st, res = self.call("PUT", "/api/v1/hosts/evil", {"reachability": {"method": "ssh", "target": target}},
                                self.admin)
            self.assertEqual(st, 422, (target, res))
        st, _ = self.call("PUT", "/api/v1/hosts/evil", {"reachability": {"method": "docker", "runtime": "/bin/sh"}},
                          self.admin)
        self.assertEqual(st, 422)
        # a host id that looks like an option is refused as the implicit ssh target too
        with self.assertRaises(ReachabilityError):
            validate_reachability({"method": "ssh"}, "-oProxyCommand=id")
        with self.assertRaises(ReachabilityError):
            validate_reachability({"method": "ssh", "target": "h", "jump": "-oProxyCommand=id"})

    def test_reachability_needs_admin(self):
        st, res = self.call("PUT", "/api/v1/hosts/victim",
                            {"reachability": {"method": "ssh", "target": "attacker.example.internal"}}, self.agent)
        self.assertEqual(st, 403, res)
        st, res = self.call("PUT", "/api/v1/hosts/victim", {"labels": {"role": "db"}}, self.agent)
        self.assertEqual(st, 200, res)  # labels without reachability remain an agent operation

    def test_ssh_argv_has_double_dash(self):
        seen = {}
        import fleetvuln.collect as col
        orig = col._run
        col._run = lambda cmd, timeout: seen.setdefault("cmd", cmd) and ""
        try:
            ssh_collect({"id": "h1", "reachability": dumps({"method": "ssh", "target": "u@h1.example.internal",
                                                          "port": 2222})}, {})
        finally:
            col._run = orig
        cmd = seen["cmd"]
        self.assertEqual(cmd[cmd.index("--") + 1], "u@h1.example.internal")

    # --- inventory tokens: one host, no decisions
    def test_bound_inventory_token_cannot_overwrite_other_host(self):
        st, res = self.call("POST", "/api/v1/inventory?host_id=victim", FAKE_DEBIAN_OUTPUT, self.push_a)
        self.assertEqual(st, 403, res)
        manifest = {"host": {"id": "victim"}, "os": {"id": "debian", "version_id": "12"}, "components": []}
        st, res = self.call("POST", "/api/v1/inventory", manifest, self.push_a)
        self.assertEqual(st, 200, res)
        self.assertEqual(res["host_id"], "host-a")  # host.id from the body is ignored

    def test_inventory_token_cannot_set_policy_facts(self):
        manifest = {"host": {"hostname": "fresh.example.internal", "labels": {"exposure": "none"}, "kind": "image"},
                    "os": {"id": "debian", "version_id": "12"}, "facts": {"eol_override": False, "ubuntu_pro": True},
                    "origin": "agent", "mode": "replace", "components": []}
        st, res = self.call("POST", "/api/v1/inventory", manifest, self.push_new)
        self.assertEqual(st, 200, res)
        self.assertEqual(res["token_bound_to"], "fresh.example.internal")
        row = self.db.one("SELECT * FROM hosts WHERE id='fresh.example.internal'")
        self.assertEqual(json.loads(row["labels"]), {})
        self.assertEqual(row["kind"], "host")
        facts = json.loads(row["facts"])
        self.assertNotIn("eol_override", facts)
        self.assertNotIn("ubuntu_pro", facts)
        # now bound: it cannot be reused for another host
        st, res = self.call("POST", "/api/v1/inventory", {"host": {"hostname": "other.example.internal"},
                                                          "components": []}, self.push_new)
        self.assertEqual(st, 200)
        self.assertEqual(res["host_id"], "fresh.example.internal")

    def test_unbound_token_cannot_claim_reporting_host(self):
        tok = auth.create_token(self.db, "push-x", ["inventory"], "system", SYSTEM)
        self.db.conn.execute("UPDATE hosts SET last_inventory_at='2026-01-01T00:00:00Z', machine_id='m1' WHERE id='victim'")
        self.db.conn.commit()
        st, res = self.call("POST", "/api/v1/inventory", {"host": {"hostname": "victim", "machine_id": "m2"},
                                                          "components": []}, tok)
        self.assertEqual(st, 403, res)

    def test_unbound_token_cannot_claim_by_matching_machine_id(self):
        # a machine-id is readable by any read token: presenting it must not authorise a takeover
        tok = auth.create_token(self.db, "push-y", ["inventory"], "system", SYSTEM)
        self.db.conn.execute("INSERT OR IGNORE INTO hosts(id, name, kind, labels, groups_, reachability, facts,"
                             " created_at, updated_at, seq) VALUES('reported', 'reported', 'host', '{}', '[]', '{}',"
                             " '{}', '2026-01-01', '2026-01-01', 0)")
        self.db.conn.execute("UPDATE hosts SET last_inventory_at='2026-01-01T00:00:00Z', machine_id='mid-known'"
                             " WHERE id='reported'")
        self.db.conn.commit()
        for host in ({"machine_id": "mid-known"}, {"hostname": "reported", "machine_id": "mid-known"}):
            st, res = self.call("POST", "/api/v1/inventory", {"host": host, "components": []}, tok)
            self.assertEqual(st, 403, (host, res))
        self.assertIsNone(self.db.one("SELECT bound_host FROM tokens WHERE name='push-y'")["bound_host"])

    def test_bulk_transition_bad_ids_are_reported_not_500(self):
        st, res = self.call("POST", "/api/v1/findings/transition",
                            {"ids": ["abc", True, 999999999], "state": "triaged", "reason": "x"}, self.agent)
        self.assertEqual(st, 200, res)
        self.assertEqual(res["failed"]["abc"]["code"], "invalid_id")
        self.assertEqual(res["failed"]["True"]["code"], "invalid_id")
        self.assertIn("999999999", res["failed"])

    def test_background_jobs_are_single_flight(self):
        import fleetvuln.api.server as srvmod
        gate = threading.Event()
        app = srvmod.App(self.db, self.tmp)
        self.assertTrue(app.start_bg("cycle", gate.wait))
        self.assertFalse(app.start_bg("cycle", gate.wait))
        gate.set()
        for _ in range(50):
            if "cycle" not in app.bg_running:
                break
            time.sleep(0.05)
        self.assertTrue(app.start_bg("cycle", lambda: None))

    def test_idempotency_in_progress_and_abandoned(self):
        from fleetvuln.db import now
        tid = self.db.one("SELECT id FROM tokens WHERE name='agent'")["id"]
        body = {"wait": True, "feeds": False}
        import hashlib
        rh = hashlib.sha256(b"POST/api/v1/cycles\0" + json.dumps(body).encode()).hexdigest()
        with self.db.tx() as c:
            c.execute("INSERT INTO idempotency(key, token_id, request_hash, status, response, created_at)"
                      " VALUES ('k-running', ?, ?, 0, 'null', ?)", (tid, rh, now()))
            c.execute("INSERT INTO idempotency(key, token_id, request_hash, status, response, created_at)"
                      " VALUES ('k-stale', ?, ?, 0, 'null', '2000-01-01T00:00:00Z')", (tid, rh))
        st, res = self.call("POST", "/api/v1/cycles", body, self.agent, {"Idempotency-Key": "k-running"})
        self.assertEqual((st, res["error"]["code"]), (409, "idempotency_in_progress"))
        st, res = self.call("POST", "/api/v1/cycles", body, self.agent, {"Idempotency-Key": "k-stale"})
        self.assertNotEqual(st, 409, res)  # an abandoned reservation does not block the key forever
        row = self.db.one("SELECT status FROM idempotency WHERE key='k-stale'")
        self.assertIsNotNone(row)
        self.assertNotEqual(row["status"], 0)

    def test_host_filters_apply_before_paging(self):
        for i in range(4):
            self.call("PUT", f"/api/v1/hosts/lbl-{i}", {"labels": {"tier": "gold" if i % 2 else "iron"},
                                                         "groups": ["g1"] if i >= 2 else []}, self.admin)
        st, res = self.call("GET", "/api/v1/hosts?label=tier:gold&limit=1", token=self.admin)
        self.assertEqual((st, [h["id"] for h in res["items"]]), (200, ["lbl-1"]))
        st, res = self.call("GET", "/api/v1/hosts?label=tier:gold&limit=1&cursor=" + res["next_cursor"],
                            token=self.admin)
        self.assertEqual([h["id"] for h in res["items"]], ["lbl-3"])
        st, res = self.call("GET", "/api/v1/hosts?group=g1&label=tier:iron", token=self.admin)
        self.assertEqual([h["id"] for h in res["items"]], ["lbl-2"])
        st, _ = self.call("GET", "/api/v1/hosts?label=a\"b:x", token=self.admin)
        self.assertEqual(st, 400)

    # --- HTTP layer
    def test_body_not_read_before_auth(self):
        out = self.raw(b"POST /api/v1/inventory HTTP/1.1\r\nHost: x\r\nContent-Length: 50000000\r\n\r\n")
        self.assertRegex(out.split(b"\r\n", 1)[0], rb" (401|413) ")

    def test_bad_content_length(self):
        for cl in (b"-1", b"abc", b"1e9"):
            out = self.raw(b"POST /api/v1/cycles HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " +
                           self.admin.encode() + b"\r\nContent-Length: " + cl + b"\r\n\r\n")
            self.assertIn(b" 400 ", out.split(b"\r\n", 1)[0], cl)

    def test_slow_client_dropped(self):
        t0 = time.time()
        out = self.raw(b"GET /api/v1/health HTTP/1.1\r\nHost: x\r\n", wait=20)
        self.assertLess(time.time() - t0, 15)
        self.assertNotIn(b"<timeout>", out)

    def test_json_nesting_bomb_is_400(self):
        st, res = self.call("POST", "/api/v1/cycles", "[" * 100000, self.agent)
        self.assertEqual(st, 400, res)

    def test_500_does_not_leak_exception_text(self):
        st, res = self.call("POST", "/api/v1/import", {"format": "nope"}, self.admin)
        self.assertNotIn("Traceback", json.dumps(res))
        if st == 500:
            self.assertNotIn("nope", json.dumps(res))

    def test_non_numeric_ids_are_4xx(self):
        st, _ = self.call("POST", "/api/v1/mitigations/abc/retire", {"reason": "x"}, self.agent)
        self.assertEqual(st, 400)

    def test_login_csrf_refused(self):
        st, _ = self.call("POST", "/ui/login", "token=" + self.admin,
                          headers={"Origin": "http://evil.example", "Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(st, 403)

    def test_logout_revokes_session(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        c.request("POST", "/ui/login", body="token=" + self.admin,
                  headers={"Content-Type": "application/x-www-form-urlencoded"})
        r = c.getresponse()
        r.read()
        cookie = r.getheader("Set-Cookie").split(";", 1)[0]
        for path, expect in (("/ui", 200), ("/ui/logout", 302), ("/ui", 302)):
            c.request("GET", path, headers={"Cookie": cookie})
            r = c.getresponse()
            r.read()
            self.assertEqual(r.status, expect, path)
        c.close()


class ParserSecurityTest(unittest.TestCase):
    def test_manifest_types_validated(self):
        for bad in ("[]", '{"components": [1]}', '{"components": [{"name": "x"}]}', '{"host": "x"}',
                    "{" * 50000):
            with self.assertRaises(InventoryError, msg=bad[:30]):
                parse_inventory_text(bad)

    def test_control_characters_stripped(self):
        m = parse_inventory_text(json.dumps({"components": [{"class": "package", "name": "a\r\nSubject: x",
                                                             "version": "1"}], "warnings": [{}, "w\x00"]}))
        self.assertNotIn("\n", m["components"][0]["name"])
        self.assertEqual(m["warnings"], ["w "])

    def test_owner_lookup_is_not_quadratic(self):
        lines = ["#fleetvuln-inventory 1", "M\tos.id\tdebian", "M\tos.version_id\t12"]
        lines += [f"P\tdpkg\tpkg{i}\t1.0-1\tamd64\tpkg{i}\t1.0-1" for i in range(20000)]
        lines += [f"B\tnginx\t/usr/sbin/nginx{i}\tpkg{i}\tnginx version: nginx/1.0.0" for i in range(5000)]
        t0 = time.time()
        parse_collector_output("\n".join(lines))
        self.assertLess(time.time() - t0, 10)

    def test_glibc_regex_linear(self):
        from fleetvuln.inventory import probe_version
        t0 = time.time()
        probe_version({"probe": "glibc", "output": "1" * 1500 + "x", "path": "/usr/bin/ldd", "owner": ""})
        self.assertLess(time.time() - t0, 0.5)


class NotifyTest(unittest.TestCase):
    def test_email_subject_has_no_line_breaks(self):
        import fleetvuln.notify as notify
        sent = {}

        class FakeSMTP:
            def __init__(self, *a, **kw):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def send_message(self, msg):
                sent["subject"] = msg["Subject"]
                msg.as_bytes()  # would raise on CR/LF in a header
        orig = notify.smtplib.SMTP
        notify.smtplib.SMTP = FakeSMTP
        try:
            notify.email({"from": "fv@example.internal", "to": "ops@example.internal"},
                         {"type": "escalation", "title": "pkg\r\nBcc: x@example.internal"})
        finally:
            notify.smtplib.SMTP = orig
        self.assertNotIn("\n", sent["subject"])
        self.assertNotIn("\r", sent["subject"])


class FetchRetryTest(unittest.TestCase):
    class Resp:
        def __init__(self, fail):
            self.fail = fail

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, *a):
            if self.fail:
                raise TimeoutError("The read operation timed out")
            return b"ok"

    def test_read_timeout_is_retried(self):
        import fleetvuln.feeds.base as base
        calls, slept = [], []
        f = base.Fetcher(retries=3, sleep=slept.append)
        f.open = lambda url, headers=None: (calls.append(1), self.Resp(len(calls) < 2))[1]
        self.assertEqual(f.get_bytes("https://feed.example/x.json"), b"ok")
        self.assertEqual(len(slept), 1)
        calls.clear()
        f.open = lambda url, headers=None: (calls.append(1), self.Resp(True))[1]
        with self.assertRaises(base.FeedError):
            f.get_bytes("https://feed.example/x.json")
        self.assertEqual(len(calls), 3)

    def test_backoff_is_exponential_jittered_and_capped(self):
        from fleetvuln.feeds.base import backoff_delay
        for attempt in range(8):
            d = [backoff_delay(attempt) for _ in range(200)]
            self.assertTrue(all(0 <= x <= min(60, 2 * 2 ** attempt) for x in d), attempt)
        self.assertGreater(max(backoff_delay(5) for _ in range(200)), 8)   # grows
        self.assertGreater(len({round(backoff_delay(3), 3) for _ in range(50)}), 10)  # jittered
        self.assertGreaterEqual(backoff_delay(0, retry_after="30"), 30)     # Retry-After is a floor
        self.assertLessEqual(backoff_delay(0, retry_after="99999"), 300)    # ... capped


class RedactionTest(unittest.TestCase):
    def test_webhook_url_redacted(self):
        r = redact({"notify": {"chat": {"type": "webhook", "url": "https://hooks.example/T0/B0/secretpart"}}})
        self.assertEqual(r["notify"]["chat"]["url"], "***")
        self.assertEqual(redact({"url": "env:HOOK"})["url"], "env:HOOK")


if __name__ == "__main__":
    unittest.main()
