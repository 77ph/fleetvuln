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

    def test_scan_import_needs_agent(self):
        doc = b'<nmaprun start="1797365244"><scaninfo protocol="tcp" services="1-1000"/></nmaprun>'
        read = auth.create_token(self.db, "reader-scan", ["read"], "ai", SYSTEM)
        self.assertEqual(self.call("POST", "/api/v1/scans", doc, read)[0], 403)
        self.assertEqual(self.call("POST", "/api/v1/scans", doc)[0], 401)
        st, body = self.call("POST", "/api/v1/scans?host=no-such-host", doc, self.agent)
        self.assertEqual((st, body["error"]["code"] if isinstance(body, dict) and "error" in body else body),
                         (422, "invalid_scan"))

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
    def test_scan_xml_entities_refused(self):
        # an imported nmap file is operator-supplied XML: no entity expansion (billion laughs), no external entities
        from fleetvuln import scan
        bombs = [b'<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY a "' + b"a" * 1000 + b'">'
                 + b"".join(b'<!ENTITY a%d "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">' % i for i in range(9))
                 + b']><nmaprun start="1797365244">&a8;</nmaprun>',
                 b'<?xml version="1.0"?><!DOCTYPE nmaprun SYSTEM "file:///etc/passwd"><nmaprun start="1797365244"/>',
                 b'<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/hostname">]>'
                 b'<nmaprun start="1797365244">&x;</nmaprun>']
        for b in bombs:
            t0 = time.time()
            try:
                r = scan.parse_nmap(b)
            except scan.ScanError:
                r = None
            self.assertLess(time.time() - t0, 1)
            self.assertNotIn("root:", json.dumps(r))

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


class FeedIntegrityTest(unittest.TestCase):
    """Feed data without signatures: redirects, rollback, truncation and replay must not change stored data."""

    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.tmp = self._td.name
        self.db = Database(os.path.join(self.tmp, "fv.db"))

    def tearDown(self):
        self._td.cleanup()

    def serve(self, handler):
        import http.server
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv.server_address[1]

    def test_redirects_stay_on_host_and_never_downgrade(self):
        import http.server
        import urllib.request
        from fleetvuln.feeds.base import FeedError, Fetcher, _RedirectPolicy

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/same":
                    self.send_response(302)
                    self.send_header("Location", "/data")
                elif self.path == "/away":
                    self.send_response(302)
                    self.send_header("Location", f"http://localhost:{self.server.server_address[1]}/data")
                else:
                    self.send_response(200)
                self.end_headers()
                if self.path == "/data":
                    self.wfile.write(b"ok")

            def log_message(self, *a):
                pass
        port = self.serve(H)
        f = Fetcher(retries=1)
        self.assertEqual(f.get_bytes(f"http://127.0.0.1:{port}/same"), b"ok")
        with self.assertRaises(FeedError) as cm:
            f.get_bytes(f"http://127.0.0.1:{port}/away")
        self.assertIn("allow_redirect_hosts", str(cm.exception))
        self.assertEqual(Fetcher(retries=1, allow_redirect_hosts=["localhost"]).get_bytes(
            f"http://127.0.0.1:{port}/away"), b"ok")

        class FP:
            def close(self):
                pass
        req = urllib.request.Request("https://feeds.example.internal/a")
        with self.assertRaises(FeedError) as cm:
            _RedirectPolicy().redirect_request(req, FP(), 302, "Found", {}, "http://feeds.example.internal/a")
        self.assertIn("downgrades https", str(cm.exception))

    def test_older_advisory_does_not_roll_back_a_newer_one(self):
        from fleetvuln.feeds.base import Store
        st = Store(self.db)
        row = [{"kind": "distro", "ecosystem": "Debian:12", "package": "p", "scheme": "dpkg",
                "ranges": [{"introduced": "0", "fixed": "1.2-1"}]}]
        st.put_advisory("osv:X-1", "osv", "2099-02-01T00:00:00Z", ["CVE-2099-0301"], row, {})
        unfixed = [dict(row[0], ranges=[{"introduced": "0"}])]
        self.assertFalse(st.put_advisory("osv:X-1", "osv", "2099-01-01T00:00:00.123Z", ["CVE-2099-0301"], unfixed, {}))
        self.assertEqual(st.stale, 1)
        self.assertIn("fixed", self.db.one("SELECT ranges FROM affected WHERE advisory_id='osv:X-1'")["ranges"])
        self.assertTrue(st.put_advisory("osv:X-1", "osv", "2099-03-01T00:00:00Z", ["CVE-2099-0301"], unfixed, {}))
        # operator-written local advisories are theirs to edit
        st.put_advisory("local:Y", "local", "2099-02-01T00:00:00Z", ["CVE-2099-0302"], row, {})
        self.assertTrue(st.put_advisory("local:Y", "local", "2099-01-01T00:00:00Z", ["CVE-2099-0302"], unfixed, {}))

    def test_truncated_osv_export_is_refused_unless_full(self):
        from helpers import build_osv_mirror
        from fleetvuln.feeds.base import Fetcher
        from fleetvuln.feeds.osv import OSVSource
        base = build_osv_mirror(os.path.join(self.tmp, "mirror"))
        src = OSVSource(self.db, {"base_url": base, "ecosystems": ["Debian"]}, Fetcher(offline=True), self.tmp)
        src.save_state("osv:Debian", stats={"full_records": 5000})  # the previous export was much larger
        res = src.sync(log=lambda m: None)
        self.assertIn("error", res["Debian"])
        self.assertIn("truncated", src.state("osv:Debian")["error"])
        self.assertEqual(self.db.one("SELECT COUNT(*) AS n FROM advisories")["n"], 0)  # nothing applied
        res = src.sync(full=True, log=lambda m: None)
        self.assertNotIn("error", res["Debian"])
        self.assertGreater(res["Debian"]["full_records"], 0)

    def test_nvd_full_sync_with_far_fewer_cves_is_refused(self):
        import http.server
        from fleetvuln.feeds.base import FeedError, Fetcher
        from fleetvuln.feeds.nvd import NVDSource
        with self.db.tx() as c:
            for i in range(1500):
                c.execute("INSERT INTO advisories(id, source, modified, digest) VALUES (?, 'nvd', '2099', 'd')",
                          (f"nvd:CVE-2099-{10000 + i}",))

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = json.dumps({"totalResults": 3, "vulnerabilities": []}).encode()
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        port = self.serve(H)
        src = NVDSource(self.db, {"api_url": f"http://127.0.0.1:{port}/cves"}, Fetcher(retries=1), self.tmp)
        with self.assertRaises(FeedError):
            src.sync(log=lambda m: None)
        self.assertEqual(src.state()["status"], "error")

    def test_kev_catalog_checks(self):
        from fleetvuln.feeds.base import FeedError, Fetcher
        from fleetvuln.feeds.extra import KEVSource
        k = KEVSource(self.db, {}, Fetcher(offline=True), self.tmp)
        cat = {"dateReleased": "2099-02-01T00:00:00Z",
               "vulnerabilities": [{"cveID": f"CVE-2099-{2000 + i}"} for i in range(200)]}
        k.import_data(dict(cat, count=200))
        with self.assertRaises(FeedError):  # count does not match the list: truncated or edited
            k.import_data(dict(cat, count=201))
        short = dict(cat, vulnerabilities=cat["vulnerabilities"][:150])
        with self.assertRaises(FeedError):  # 50 known-exploited entries would silently disappear
            k.import_data(short)
        self.assertEqual(self.db.one("SELECT COUNT(*) AS n FROM vulns WHERE kev=1")["n"], 200)
        self.assertEqual(k.import_data(short, force=True)["removed"], 50)
        with self.assertRaises(FeedError):
            k.import_data({"vulnerabilities": []})
        # replay: an older catalog than the one applied
        path = os.path.join(self.tmp, "kev.json")
        for released, ok in (("2099-03-01T00:00:00Z", True), ("2099-01-01T00:00:00Z", False)):
            with open(path, "w") as fh:
                json.dump(dict(short, dateReleased=released), fh)
            k2 = KEVSource(self.db, {"url": "file://" + path}, Fetcher(offline=True), self.tmp)
            if ok:
                k2.sync(log=lambda m: None)
            else:
                with self.assertRaises(FeedError):
                    k2.sync(log=lambda m: None)
                k2.sync(full=True, log=lambda m: None)  # deliberately accepted

    def test_epss_file_checks(self):
        from fleetvuln.feeds.base import FeedError, Fetcher
        from fleetvuln.feeds.extra import EPSSSource
        with self.db.tx() as c:
            for i in range(3):
                c.execute("INSERT INTO vulns(id, first_seen, seq) VALUES (?, '2099', 1)", (f"CVE-2099-{3000 + i}",))
        e = EPSSSource(self.db, {}, Fetcher(offline=True), self.tmp)

        def text(date, rows):
            return f"#model_version:v1,score_date:{date}\ncve,epss,percentile\n" + "".join(
                f"{c},{v},0.5\n" for c, v in rows)
        res = e.import_text(text("2099-02-01T00:00:00Z", [("CVE-2099-3000", "0.5"), ("CVE-2099-3001", "7"),
                                                           ("CVE-2099-3002", "nan?"), ("x", "0.1")]))
        self.assertEqual((res["updated"], res["invalid"]), (1, 3))
        self.assertIsNone(self.db.one("SELECT epss FROM vulns WHERE id='CVE-2099-3001'")["epss"])
        e.save_state(cursor=res["score_date"], stats={"rows": 20000})
        with self.assertRaises(FeedError):  # replay of an older file
            e.import_text(text("2099-01-01T00:00:00Z", [("CVE-2099-3000", "0.9")]))
        with self.assertRaises(FeedError):  # 1 row where 20000 were
            e.import_text(text("2099-03-01T00:00:00Z", [("CVE-2099-3000", "0.9")]))
        self.assertEqual(self.db.one("SELECT epss FROM vulns WHERE id='CVE-2099-3000'")["epss"], 0.5)
        e.import_text(text("2099-03-01T00:00:00Z", [("CVE-2099-3000", "0.9")]), force=True)
        self.assertEqual(self.db.one("SELECT epss FROM vulns WHERE id='CVE-2099-3000'")["epss"], 0.9)


if __name__ == "__main__":
    unittest.main()
