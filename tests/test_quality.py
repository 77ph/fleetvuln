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


class RemediationTargetTest(unittest.TestCase):
    def test_package_scheme_picks_the_real_highest_fix(self):
        from fleetvuln.versions import compare
        # what briefing now uses for deb units; 'generic' got these wrong
        self.assertGreater(compare("dpkg", "3.0.7-1+deb12u10", "3.0.7-1+deb12u9")[0], 0)
        self.assertGreater(compare("dpkg", "1:1.0-1", "2.0-1")[0], 0)


if __name__ == "__main__":
    unittest.main()
