"""Regression tests for the engineering review: missed-update and ordering bugs."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from helpers import aff, make_db, osv  # noqa: E402

from fleetvuln.correlate.runner import changed_vulns  # noqa: E402
from fleetvuln.feeds.base import FeedError  # noqa: E402
from fleetvuln.feeds.osv import OSVSource  # noqa: E402


class FakeFetcher:
    def __init__(self, csv: str, records: dict, failing: set):
        self.csv, self.records, self.failing = csv, records, failing

    def get_bytes(self, url, headers=None):
        if url.endswith("modified_id.csv"):
            return self.csv.encode()
        vid = url.rsplit("/", 1)[1][:-len(".json")]
        if vid in self.failing:
            raise FeedError(f"{url}: TimeoutError while reading")
        return json.dumps(self.records[vid]).encode()


class OSVDeltaCursorTest(unittest.TestCase):
    def test_cursor_never_passes_a_failed_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = make_db(tmp)
            csv = "\n".join(["2099-03-04T00:00:00Z,OSV-2099-4", "2099-03-03T00:00:00Z,OSV-2099-3",
                             "2099-03-02T00:00:00Z,OSV-2099-2", "2099-03-01T00:00:00Z,OSV-2099-1"])
            recs = {f"OSV-2099-{i}": osv(f"OSV-2099-{i}", [f"CVE-2099-01{i}0"], [aff("Debian:12", "pkg", "1.1")])
                    for i in range(1, 5)}
            src = OSVSource(db, {}, FakeFetcher(csv, recs, {"OSV-2099-3"}), tmp)
            res = src._sync_eco("Debian", "2099-03-01T00:00:00Z", log=lambda m: None)
            self.assertEqual(res["failed"], 1)
            self.assertEqual(res["cursor"], "2099-03-02T00:00:00Z")  # just before the failed record
            src.fetcher.failing = set()
            res = src._sync_eco("Debian", res["cursor"], log=lambda m: None)
            self.assertEqual((res["failed"], res["cursor"]), (0, "2099-03-04T00:00:00Z"))
            self.assertTrue(db.one("SELECT 1 FROM vulns WHERE id='CVE-2099-0130'"))

    def test_no_failures_moves_cursor_to_newest(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = make_db(tmp)
            csv = "2099-03-02T00:00:00Z,OSV-2099-2\n2099-03-01T00:00:00Z,OSV-2099-1"
            recs = {"OSV-2099-2": osv("OSV-2099-2", ["CVE-2099-0120"], [aff("Debian:12", "pkg", "1.1")])}
            src = OSVSource(db, {}, FakeFetcher(csv, recs, set()), tmp)
            self.assertEqual(src._sync_eco("Debian", "2099-03-01T00:00:00Z", log=lambda m: None)["cursor"],
                             "2099-03-02T00:00:00Z")


class SeqWindowTest(unittest.TestCase):
    def test_changed_vulns_respects_upper_bound(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = make_db(tmp)
            with db.tx() as c:
                for i, seq in ((1, 5), (2, 10), (3, 15)):
                    c.execute("INSERT INTO vulns(id, seq, first_seen) VALUES (?,?,?)",
                              (f"CVE-2099-090{i}", seq, "2099-01-01"))
            self.assertEqual(changed_vulns(db, 5, 10), {"CVE-2099-0902"})
            self.assertEqual(changed_vulns(db, 5), {"CVE-2099-0902", "CVE-2099-0903"})


class FailedHostRetryTest(unittest.TestCase):
    def test_failed_host_gets_full_pass_next_cycle(self):
        import fleetvuln.correlate.runner as runner
        with tempfile.TemporaryDirectory() as tmp:
            db = make_db(tmp)
            with db.tx() as c:
                c.execute("INSERT INTO hosts(id, name, kind, labels, groups_, reachability, facts, created_at,"
                          " updated_at, seq) VALUES('h1','h1','host','{}','[]','{}','{}','2099','2099',1)")
                c.execute("INSERT INTO vulns(id, seq, first_seen) VALUES ('CVE-2099-0999', 7, '2099')")
                c.execute("UPDATE counter SET value=8 WHERE name='seq'")
            orig = runner.correlate_host

            def boom(*a, **kw):
                raise RuntimeError("synthetic failure")
            runner.correlate_host = boom
            try:
                res = runner.correlate(db, since_seq=5, until_seq=8, log=lambda m: None)
            finally:
                runner.correlate_host = orig
            self.assertEqual(res["errors"][0]["host"], "h1")
            self.assertGreater(db.one("SELECT seq FROM hosts WHERE id='h1'")["seq"], 8)


class IncrementalCorrelationTest(unittest.TestCase):
    MANIFEST = {"host": {"hostname": "h1", "machine_id": "mid-h1"}, "os": {"id": "debian", "version_id": "12"},
                "components": [{"class": "package", "name": "pkg", "version": "1.0-1", "pkg_type": "deb",
                                "source_name": "pkg", "source_version": "1.0-1"}]}

    def test_identical_inventory_does_not_force_full_pass(self):
        import copy
        from fleetvuln import inventory
        from fleetvuln.db import SYSTEM
        with tempfile.TemporaryDirectory() as tmp:
            db = make_db(tmp)
            inventory.ingest(db, copy.deepcopy(self.MANIFEST), SYSTEM)
            s1 = db.one("SELECT seq FROM hosts WHERE id='h1'")["seq"]
            inventory.ingest(db, copy.deepcopy(self.MANIFEST), SYSTEM)
            self.assertEqual(db.one("SELECT seq FROM hosts WHERE id='h1'")["seq"], s1)
            m = copy.deepcopy(self.MANIFEST)
            m["components"][0]["version"] = "1.0-2"
            inventory.ingest(db, m, SYSTEM)
            s2 = db.one("SELECT seq FROM hosts WHERE id='h1'")["seq"]
            self.assertGreater(s2, s1)
            m["components"].append({"class": "package", "name": "other", "version": "2", "pkg_type": "deb"})
            inventory.ingest(db, m, SYSTEM)
            s3 = db.one("SELECT seq FROM hosts WHERE id='h1'")["seq"]
            self.assertGreater(s3, s2)
            # a host coming back from staleness gets a full pass even with the same inventory
            with db.tx() as c:
                c.execute("UPDATE hosts SET last_inventory_at='2000-01-01T00:00:00Z' WHERE id='h1'")
            inventory.ingest(db, m, SYSTEM)
            self.assertGreater(db.one("SELECT seq FROM hosts WHERE id='h1'")["seq"], s3)

    def test_reprioritize_runs_once_per_policy_or_epss_change(self):
        from fleetvuln.cycle import reprioritize_if_inputs_changed
        with tempfile.TemporaryDirectory() as tmp:
            db = make_db(tmp)
            self.assertIsNotNone(reprioritize_if_inputs_changed(db, log=lambda m: None))
            self.assertIsNone(reprioritize_if_inputs_changed(db, log=lambda m: None))
            with db.tx() as c:
                c.execute("INSERT INTO feed_state(source, last_success) VALUES('epss', '2099-01-02T00:00:00Z')"
                          " ON CONFLICT(source) DO UPDATE SET last_success=excluded.last_success")
            self.assertIsNotNone(reprioritize_if_inputs_changed(db, log=lambda m: None))


class StateRaceTest(unittest.TestCase):
    def test_state_change_is_compare_and_set(self):
        from fleetvuln.db import SYSTEM
        from fleetvuln.findings import Findings, LifecycleError
        with tempfile.TemporaryDirectory() as tmp:
            db = make_db(tmp)
            with db.tx() as c:
                c.execute("INSERT INTO hosts(id, name, kind, labels, groups_, reachability, facts, created_at,"
                          " updated_at, seq) VALUES('h1','h1','host','{}','[]','{}','{}','2099','2099',1)")
                fid = c.execute("INSERT INTO findings(host_id, component_key, vuln_id, verdict, strategy, explanation,"
                                " state, first_seen, updated_at, seq, created_seq) VALUES ('h1','package:deb:x:',"
                                " 'CVE-2099-0001','affected','distro-package','{}','closed','2099','2099',1,1)").lastrowid
            fs = Findings(db)
            with self.assertRaises(LifecycleError) as cm:
                with db.tx() as c:  # a writer that read 'new' before someone else closed the finding
                    fs._set_state(c, fid, "new", "mitigated", SYSTEM, "stale read")
            self.assertEqual(cm.exception.code, "conflict")
            self.assertEqual(db.one("SELECT state FROM findings WHERE id=?", (fid,))["state"], "closed")


class NVDResumeTest(unittest.TestCase):
    def test_interrupted_full_sync_resumes_where_it_stopped(self):
        import fleetvuln.feeds.nvd as nvd
        from helpers import nvd_cve
        pages = [[nvd_cve(f"CVE-2099-{8000 + i}", "test")["vulnerabilities"][0] for i in range(p * 2, p * 2 + 2)]
                 for p in range(3)]
        asked = []

        class F:
            fail_at = 2

            def get_bytes(self, url, headers=None):
                idx = int(url.split("startIndex=")[1].split("&")[0])
                asked.append(idx)
                page = idx // 2
                if page == self.fail_at:
                    raise RuntimeError("synthetic outage")
                return json.dumps({"totalResults": 6, "vulnerabilities": pages[page]}).encode()
        orig_page, orig_sleep = nvd.PAGE, nvd.time.sleep
        nvd.PAGE, nvd.time.sleep = 2, (lambda s: None)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                db = make_db(tmp)
                f = F()
                src = nvd.NVDSource(db, {}, f, tmp)
                with self.assertRaises(Exception):
                    src.sync(log=lambda m: None)
                self.assertEqual(asked, [0, 2, 4])
                asked.clear()
                f.fail_at = None
                res = src.sync(log=lambda m: None)
                self.assertEqual(asked, [4], "resumed at the failed page, not from index 0")
                self.assertEqual(res["fetched"], 2)
                self.assertIsNone(db.one("SELECT value FROM meta WHERE key='nvd_resume'"))
                self.assertEqual(db.one("SELECT COUNT(*) FROM vulns")[0], 6)
        finally:
            nvd.PAGE, nvd.time.sleep = orig_page, orig_sleep


class NotifyBackoffTest(unittest.TestCase):
    def test_failed_delivery_backs_off_and_is_capped(self):
        import fleetvuln.notify as notify
        calls = []

        def broken(ch, ev):
            calls.append(ev["dedupe_key"])
            raise TimeoutError("blackholed")
        with tempfile.TemporaryDirectory() as tmp:
            db = make_db(tmp)
            import fleetvuln.plugins as plugins
            orig_notifiers = plugins.notifiers
            plugins.notifiers = lambda cfg: {"broken": broken}
            try:
                cfg = {"notify": {"chat": {"type": "broken", "events": ["escalation"]}}}
                ev = [{"type": "escalation", "dedupe_key": "esc:1", "title": "t"}]
                notify.dispatch(db, cfg, ev, log=lambda m: None)
                notify.dispatch(db, cfg, ev, log=lambda m: None)  # within backoff: not retried
                self.assertEqual(calls, ["esc:1"])
                with db.tx() as c:
                    c.execute("UPDATE notifications SET next_attempt_at='2000-01-01T00:00:00Z', attempts=?",
                              (notify.MAX_ATTEMPTS - 1,))
                notify.dispatch(db, cfg, ev, log=lambda m: None)
                self.assertEqual(db.one("SELECT status FROM notifications")["status"], "abandoned")
                notify.dispatch(db, cfg, ev, log=lambda m: None)
                self.assertEqual(len(calls), 2)
                # time budget: once exceeded, the rest is deferred, not attempted
                t = iter([0, 0, 10 ** 6, 10 ** 6, 10 ** 6])
                evs = [{"type": "escalation", "dedupe_key": f"esc:{i}", "title": "t"} for i in range(10, 13)]
                res = notify.dispatch(db, cfg, evs, log=lambda m: None, clock=lambda: next(t))
                self.assertEqual(res["deferred"], 2)
            finally:
                plugins.notifiers = orig_notifiers


class FeedLockTest(unittest.TestCase):
    def test_concurrent_feed_sync_is_skipped(self):
        import fcntl
        from fleetvuln.cycle import sync_feeds
        with tempfile.TemporaryDirectory() as tmp:
            db = make_db(tmp)
            with open(os.path.join(tmp, "feeds.lock"), "a") as lf:
                fcntl.flock(lf, fcntl.LOCK_EX)
                res = sync_feeds(db, {"feeds": {}}, tmp, log=lambda m: None)
            self.assertIn("skipped", res)


class AbortedRowsTest(unittest.TestCase):
    def test_leftover_running_rows_are_marked_aborted(self):
        from fleetvuln.cycle import run_cycle
        with tempfile.TemporaryDirectory() as tmp:
            db = make_db(tmp)
            with db.tx() as c:
                c.execute("INSERT INTO cycles(started_at, status) VALUES ('2099-01-01T00:00:00Z', 'running')")
            run_cycle(db, tmp, feeds=False, collect=False, log=lambda m: None)
            self.assertEqual(db.one("SELECT status FROM cycles ORDER BY id LIMIT 1")["status"], "aborted")


class FeedBreakerTest(unittest.TestCase):
    def test_failing_feed_is_skipped_until_backoff_expires(self):
        import fleetvuln.cycle as cycle
        import fleetvuln.plugins as plugins
        calls = []

        class Dead:
            default_enabled = True

            def __init__(self, *a):
                pass

            def sync(self, full=False, log=print):
                calls.append(1)
                raise RuntimeError("read timeout")
        orig = plugins.sources
        plugins.sources = lambda cfg: {"dead": Dead}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                db = make_db(tmp)
                q = lambda m: None  # noqa: E731
                self.assertIn("error", cycle.sync_feeds(db, {"feeds": {}}, tmp, log=q)["dead"])
                self.assertIn("skipped", cycle.sync_feeds(db, {"feeds": {}}, tmp, log=q)["dead"])
                self.assertEqual(len(calls), 1)
                cycle.sync_feeds(db, {"feeds": {}}, tmp, only=["dead"], log=q)  # explicit sync always tries
                self.assertEqual(len(calls), 2)
                brk = json.loads(db.one("SELECT value FROM meta WHERE key='feed_breaker:dead'")["value"])
                self.assertEqual(brk["fails"], 2)
                Dead.sync = lambda self, full=False, log=print: {"ok": 1}
                with db.tx() as c:
                    c.execute("UPDATE meta SET value='{\"fails\": 2, \"next\": \"2000-01-01T00:00:00Z\"}'"
                              " WHERE key='feed_breaker:dead'")
                self.assertEqual(cycle.sync_feeds(db, {"feeds": {}}, tmp, log=q)["dead"], {"ok": 1})
                self.assertIsNone(db.one("SELECT value FROM meta WHERE key='feed_breaker:dead'"))
        finally:
            plugins.sources = orig

    def test_fetch_deadline_bounds_retries(self):
        from fleetvuln.feeds.base import FeedError, Fetcher
        t = [0.0]
        f = Fetcher(retries=10, sleep=lambda s: None, deadline=300, clock=lambda: t[0])
        calls = []

        class R:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, *a):
                t[0] += 120  # every attempt burns a full read timeout
                raise TimeoutError("timed out")
        f.open = lambda url, headers=None: (calls.append(1), R())[1]
        with self.assertRaises(FeedError):
            f.get_bytes("https://feed.example/x.csv.gz")
        self.assertEqual(len(calls), 3)  # 120, 240, 360 > 300: stop, not 10 attempts


class RulesChangeTest(unittest.TestCase):
    def test_rules_change_forces_one_full_pass(self):
        import fleetvuln.cycle as cycle
        with tempfile.TemporaryDirectory() as tmp:
            db = make_db(tmp)
            seen = []
            orig = cycle.correlate
            cycle.correlate = lambda db, since_seq=None, **kw: (seen.append(since_seq), {"hosts": 0})[1]
            try:
                q = lambda m: None  # noqa: E731
                cycle.run_cycle(db, tmp, feeds=False, log=q)   # first cycle: full anyway
                cycle.run_cycle(db, tmp, feeds=False, log=q)   # same rules: delta
                with db.tx() as c:
                    c.execute("UPDATE meta SET value='old-rules' WHERE key='rules_fingerprint'")
                cycle.run_cycle(db, tmp, feeds=False, log=q)   # rules changed: full
                cycle.run_cycle(db, tmp, feeds=False, log=q)   # back to delta
            finally:
                cycle.correlate = orig
            self.assertIsNone(seen[0])
            self.assertIsNotNone(seen[1])
            self.assertIsNone(seen[2])
            self.assertIsNotNone(seen[3])


class AgentUXTest(unittest.TestCase):
    def test_token_revoke_by_name_and_unknown_fails(self):
        import contextlib
        import io
        from fleetvuln import auth, cli
        with tempfile.TemporaryDirectory() as tmp:
            db = make_db(tmp)
            def run(*a, cmd="revoke"):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    cli.main(["--home", tmp, "token", cmd, *a])
                return json.loads(buf.getvalue())
            made = run("bot", "--scopes", "read", cmd="create")
            self.assertEqual(db.one("SELECT name FROM tokens WHERE id=?", (made["id"],))["name"], "bot")
            self.assertEqual(auth.authenticate(db, made["token"]).token_id, made["id"])
            with self.assertRaises(SystemExit):
                run("no-such-token")
            self.assertTrue(run("bot")["revoked"])
            out = run("bot")
            self.assertEqual((out["revoked"], out["already_revoked"]), (False, True))
            self.assertIsNotNone(db.one("SELECT revoked_at FROM tokens WHERE name='bot'")["revoked_at"])

    def test_back_to_new_hints_reopen(self):
        from fleetvuln.db import Actor
        from fleetvuln.findings import Findings, LifecycleError
        agent = Actor("bot", "ai", {"read", "agent"}, "t-bot")
        with tempfile.TemporaryDirectory() as tmp:
            db = make_db(tmp)
            with db.tx() as c:
                c.execute("INSERT INTO hosts(id, name, kind, labels, groups_, reachability, facts, created_at,"
                          " updated_at, seq) VALUES('h1','h1','host','{}','[]','{}','{}','2099','2099',1)")
                fid = c.execute("INSERT INTO findings(host_id, component_key, vuln_id, verdict, strategy, explanation,"
                                " state, first_seen, updated_at, seq, created_seq) VALUES ('h1','package:deb:x:',"
                                " 'CVE-2099-0001','affected','distro-package','{}','triaged','2099','2099',1,1)").lastrowid
            with self.assertRaises(LifecycleError) as cm:
                Findings(db).transition(agent, fid, "new", reason="undo")
            self.assertIn("reopen", cm.exception.details["hint"])


class RemediationTargetTest(unittest.TestCase):
    def test_package_scheme_picks_the_real_highest_fix(self):
        from fleetvuln.versions import compare
        # what briefing now uses for deb units; 'generic' got these wrong
        self.assertGreater(compare("dpkg", "3.0.7-1+deb12u10", "3.0.7-1+deb12u9")[0], 0)
        self.assertGreater(compare("dpkg", "1:1.0-1", "2.0-1")[0], 0)


if __name__ == "__main__":
    unittest.main()


class BriefingLimitsTest(unittest.TestCase):
    """Issues #36/#37: counts are totals, every cut list says so, and a whole unit can be moved by its id."""

    def test_totals_markers_and_unit_transition(self):
        from helpers import AI
        from fleetvuln import briefing, inventory
        from fleetvuln.api.server import App, Request, h_briefing_unit, h_bulk_transition
        from fleetvuln.correlate import runner
        from fleetvuln.db import SYSTEM
        from fleetvuln.findings import Findings
        with tempfile.TemporaryDirectory() as tmp:
            db = make_db(tmp)
            comps = [{"class": "package", "pkg_type": "deb", "name": "libmany", "version": "1.0-1",
                      "source_name": "libmany", "source_version": "1.0-1", "arch": "amd64"}]
            comps += [{"class": "package", "pkg_type": "deb", "name": f"libone{i}", "version": "1.0-1",
                       "source_name": f"libone{i}", "source_version": "1.0-1", "arch": "amd64"} for i in range(45)]
            inventory.ingest(db, {"host": {"hostname": "syn-1", "machine_id": "mid-syn-1"},
                                  "os": {"id": "debian", "version_id": "12"}, "components": comps}, SYSTEM,
                             host_id="syn-1")
            src = OSVSource(db, {}, None, tmp)
            crit = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            for i in range(250):  # one unit: 250 findings
                src.import_record(osv(f"DSA-T-{i}", [f"CVE-2099-{1000 + i}"], [aff("Debian:12", "libmany", "1.0-2")],
                                      severity=crit))
            for i in range(45):   # 45 more units
                src.import_record(osv(f"DSA-U-{i}", [f"CVE-2099-{2000 + i}"], [aff("Debian:12", f"libone{i}", "1.0-2")],
                                      severity=crit))
            src.mark_families_synced()
            runner.correlate(db, log=lambda m: None)
            fs = Findings(db)
            for i in range(60):
                fs.raise_escalation(AI, f"question {i}", "synthetic")
            b = briefing.build(db, since=0)
            self.assertEqual(b["summary"]["open_escalations"], 60)                       # #36: the real count
            self.assertEqual(b["truncated"]["escalations"], {"listed": 50, "total": 60, "more": "GET /api/v1/escalations"})
            self.assertEqual(b["summary"]["needs_decision"], 46)
            self.assertEqual((b["truncated"]["needs_decision"]["listed"], b["truncated"]["needs_decision"]["total"]),
                             (40, 46))
            self.assertEqual(len(briefing.build(db, since=0, limit=0)["needs_decision"]), 46)  # limit 0: all
            big = next(u for u in b["needs_decision"] if u["target"] == "libmany")
            self.assertEqual((big["finding_count"], len(big["finding_ids"]), big["finding_ids_truncated"]),
                             (250, 200, True))
            self.assertTrue(any("finding_ids_truncated" in h for h in b["hints"]))
            self.assertIn("truncated", briefing.compact(b))
            app = App(db, tmp)

            def req(method, query=None, body=None):
                return Request(method, "/", query or {}, {}, json.dumps(body).encode() if body else b"", {}, AI)
            st, ids = h_briefing_unit(app, req("GET", {"unit": [big["unit"]]}))
            self.assertEqual((st, ids["finding_count"], len(ids["finding_ids"])), (200, 250, 250))
            st, res = h_bulk_transition(app, req("POST", body={"unit": big["unit"], "state": "deferred",
                                                               "reason": "waiting for the vendor",
                                                               "review_at": "2099-12-31"}))
            self.assertEqual((st, len(res["ok"]), res["failed"]), (200, 250, {}))
            after = briefing.build(db, since=0)
            self.assertNotIn("libmany", [u["target"] for u in after["needs_decision"]])
            self.assertEqual(after["truncated"]["needs_decision"]["total"], 45)
            from fleetvuln.api.server import APIError
            with self.assertRaises(APIError) as cm:  # handled: the unit is gone
                h_briefing_unit(app, req("GET", {"unit": [big["unit"]]}))
            self.assertEqual(cm.exception.status, 404)


class AgentAnswersTest(unittest.TestCase):
    """Issues #42/#43: hyphenated dimensions; explain tells an unknown id from a known one that does not apply."""

    def test_hyphenated_dimensions(self):
        from fleetvuln.query import parse_dimensions
        self.assertEqual(parse_dimensions(["distro-status", "weak_evidence", "effective-severity"]),
                         ["distro_status", "weak_evidence", "effective_severity"])

    def test_explain_unknown_vs_not_applicable(self):
        from helpers import AI
        from fleetvuln import inventory
        from fleetvuln.api.server import App, Request, h_explain
        from fleetvuln.db import SYSTEM
        with tempfile.TemporaryDirectory() as tmp:
            db = make_db(tmp)
            inventory.ingest(db, {"host": {"hostname": "syn-1", "machine_id": "mid-syn-1"},
                                  "os": {"id": "debian", "version_id": "12"},
                                  "components": [{"class": "package", "pkg_type": "deb", "name": "libfoo",
                                                  "version": "1.0-1", "source_name": "libfoo",
                                                  "source_version": "1.0-1", "arch": "amd64"}]}, SYSTEM, host_id="syn-1")
            src = OSVSource(db, {}, None, tmp)
            src.import_record(osv("DSA-T-1", ["CVE-2099-3001"], [aff("Debian:12", "libother", "1.0-2")]))
            src.mark_families_synced()
            app = App(db, tmp)

            def explain(vid):
                return h_explain(app, Request("GET", "/", {"host": ["syn-1"], "vuln": [vid]}, {}, b"", {}, AI))[1]
            known = explain("CVE-2099-3001")      # known, names another package
            self.assertTrue(known["known"])
            self.assertIn("no component of this host is named", known["summary"])
            unknown = explain("CVE-2099-3999")    # no feed has it
            self.assertFalse(unknown["known"])
            self.assertIn("unknown vulnerability id", unknown["summary"])
            self.assertIn("osv:Debian", [f["source"] for f in unknown["feeds"]])


class ConfigStructureTest(unittest.TestCase):
    """A misplaced key (e.g. a notify channel under [server]) was stored and silently ignored: now refused."""

    def test_misplaced_and_unknown_keys_are_refused(self):
        from helpers import HUMAN
        from fleetvuln import config
        with tempfile.TemporaryDirectory() as tmp:
            db = make_db(tmp)
            bad = {"server": {"notify": {"sink": {"type": "command", "argv": ["true"]}}}}
            with self.assertRaises(config.ConfigError) as cm:
                config.apply(db, bad, HUMAN)
            self.assertIn("'notify' is a top-level section", str(cm.exception))
            self.assertIsNone(db.get_config("server"))  # nothing was written
            for doc, part in (({"notfy": {}}, "unknown top-level key 'notfy'"),
                              ({"collect": {"paralel": 2}}, "collect: unknown key 'paralel'"),
                              ({"notify": {"sink": {"argv": ["true"]}}}, "notify.sink: a channel needs a 'type'"),
                              ({"server": []}, "server must be an object")):
                self.assertTrue(any(part in e for e in config.validate_doc(doc)), (doc, config.validate_doc(doc)))
            good = {"_comment": "x", "server": {"listen": "127.0.0.1:8470", "_note": "y"},
                    "notify": {"sink": {"type": "command", "argv": ["true"], "events": ["escalation"]}},
                    "feeds": {"anything": {"enabled": False}}, "plugins": {"x": {}}}
            self.assertEqual(config.validate_doc(good), [])
            config.apply(db, good, HUMAN)
            self.assertIn("sink", db.get_config("notify"))
            if config.tomllib is not None:  # TOML needs Python 3.11+
                here = os.path.dirname(os.path.abspath(__file__))
                example = config.read_file(os.path.join(here, "..", "examples", "fleet.toml"))
                self.assertEqual(config.validate_doc(example), [])
