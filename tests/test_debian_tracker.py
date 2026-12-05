"""Debian security tracker notes: parsing, storage, correlation grading, conditional download."""
import gzip
import http.server
import json
import os
import threading
import unittest

from helpers import HUMAN, TempDir, aff, make_db, osv

from fleetvuln import inventory
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM
from fleetvuln.feeds import base, debian_tracker as dt
from fleetvuln.feeds.base import Fetcher, FeedError
from fleetvuln.feeds.osv import OSVSource

CRIT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

TRACKER = """\
CVE-2099-9101 (Integer overflow in the bundled zip helper ...)
\t{DLA-0000-1}
\t- zlibx 1.3-2 (bug #1001)
\t[bookworm] - zlibx <ignored> (minizip not built)
\t[bullseye] - zlibx <no-dsa> (Minor issue)
\tNOTE: https://example.invalid/fix
CVE-2099-9102 (Symlink race in a session module ...)
\t- pamx <undetermined>
\tTODO: check
CVE-2099-9103 (...)
\t- libfoo <undetermined>
\t[bookworm] - libfoo 1.0-1+deb12u1
CVE-2099-9104 (...)
\t[bookworm] - libbar <not-affected> (vulnerable code not present)
\t- libbar 2.0-1
CVE-2099-9105 (...)
\t- libbaz <unfixed> (bug #1005; unimportant)
CVE-2099-9106 (...)
\t[bookworm] - libqux <end-of-life> (no longer supported)
\t- libqux <removed>
CVE-2099-9107 (...)
\t- libquux 1.2-2
\t[bookworm] - libquux <no-dsa> (Minor issue)
CVE-2099-9108
\tRESERVED
CVE-2099-9109 (...)
\tNOT-FOR-US: something else
CVE-2099-9110 (...)
\t[sid] - libfoo 1.0
\t[nosuchrelease] - libfoo <ignored> (x)
\t- Not A Package!! <ignored>
\t[bookworm] - libfoo <ignored> (""" + "x" * 5000 + """)
TEMP-0000000-ABCDEF (...)
\t- libfoo <unfixed>
"""

PKGS = {"zlibx": "1.2-1", "pamx": "1.5-1", "libfoo": "1.0-1", "libbar": "2.0-0", "libbaz": "1.0-1",
        "libqux": "3.0-1", "libquux": "1.2-1"}
MANIFEST = {"host": {"hostname": "deb12", "machine_id": "mid-deb12"}, "os": {"id": "debian", "version_id": "12"},
            "components": [{"class": "package", "name": n, "version": v, "pkg_type": "deb", "source_name": n,
                            "source_version": v} for n, v in PKGS.items()]}


def build(tmp, text=TRACKER):
    db = make_db(tmp)
    inventory.ingest(db, MANIFEST, SYSTEM, host_id="deb12")
    o = OSVSource(db, {"store_all_releases": True}, Fetcher(offline=True), tmp)
    for i, name in enumerate(PKGS, 1):  # OSV: every package affected in Debian 12, no fix, except libquux
        cve = f"CVE-2099-910{i}"
        fixed = "1.2-2" if name == "libquux" else None
        o.import_record(osv(f"DEBIAN-{cve}", [cve], [aff("Debian:12", name, fixed)], severity=CRIT))
    o.mark_families_synced()
    path = os.path.join(tmp, "cve-list")
    with open(path, "w") as f:
        f.write(text)
    src = dt.DebianTrackerSource(db, {"url": "file://" + path}, Fetcher(offline=True), tmp)
    return db, src, path


def findings(db):
    return {r["vuln_id"]: r for r in db.q("SELECT * FROM findings WHERE host_id='deb12'")}


class ParseTest(unittest.TestCase):
    def test_annotations(self):
        p = dt.parse_annotation
        self.assertEqual(p("\t[bookworm] - zlib <ignored> (not built)"),
                         {"release": "bookworm", "package": "zlib", "status": "ignored", "reason": "not built",
                          "urgency": ""})
        self.assertEqual(p("\t- zlib 1:1.3.dfsg-2 (bug #1; unimportant)")["status"], "fixed")
        self.assertEqual(p("\t- zlib 1:1.3.dfsg-2 (bug #1; unimportant)")["urgency"], "unimportant")
        self.assertEqual(p("\t- pam <unfixed> (low)")["urgency"], "low")
        self.assertEqual(p("\t- pam <unfixed> (low)")["reason"], "")
        self.assertEqual(p("\t- pam <undetermined>")["status"], "undetermined")
        self.assertIsNone(p("\tNOTE: - zlib <ignored>"))
        self.assertIsNone(p("\t- Bad Name <ignored>"))
        self.assertIsNone(p("\t- zlib <ignored> (unterminated"))
        self.assertNotIn("\x1b", p("\t[bookworm] - zlib <ignored> (a\x1b[31mb)")["reason"])

    def test_rows(self):
        rows = {(r[0], r[1], r[2]): r[3:] for r in dt.parse(TRACKER.splitlines(True))}
        self.assertEqual(rows[("Debian:12", "zlibx", "CVE-2099-9101")], ("ignored", "minizip not built", ""))
        self.assertEqual(rows[("Debian:11", "zlibx", "CVE-2099-9101")], ("no-dsa", "Minor issue", ""))
        self.assertNotIn(("Debian", "zlibx", "CVE-2099-9101"), rows)  # a fixed unstable line is OSV's business
        self.assertEqual(rows[("Debian", "pamx", "CVE-2099-9102")], ("undetermined", "", ""))
        # a release line overrides a family-wide statement, so it is kept even though it only says "fixed"
        self.assertEqual(rows[("Debian:12", "libfoo", "CVE-2099-9103")], ("fixed", "", ""))
        self.assertEqual(rows[("Debian", "libbaz", "CVE-2099-9105")], ("unfixed", "", "unimportant"))
        self.assertEqual(rows[("Debian:12", "libqux", "CVE-2099-9106")][0], "end-of-life")
        # unknown releases, temporary ids, bad package names and oversized lines are skipped
        self.assertFalse([k for k in rows if k[2] in ("CVE-2099-9108", "CVE-2099-9109", "CVE-2099-9110")])
        self.assertFalse([k for k in rows if not k[2].startswith("CVE-")])


class CorrelationTest(unittest.TestCase):
    def test_notes_grade_verdicts_and_policy(self):
        with TempDir() as tmp:
            db, src, _ = build(tmp)
            res = src.sync(log=lambda m: None)
            self.assertEqual(res["mode"], "full")
            runner.correlate(db, log=lambda m: None)
            f = findings(db)
            # ignored: still affected, reason shown, severity capped by policy
            z = f["CVE-2099-9101"]
            self.assertEqual((z["verdict"], z["severity"], z["effective_severity"], z["priority"]),
                             ("affected", "critical", "medium", "P4"))
            self.assertIn("minizip not built", z["explanation"])
            self.assertIn("distro_no_dsa_cap", z["explanation"])
            self.assertEqual(json.loads(z["remediation"])["distro_status"], "ignored")
            # undetermined (family-wide): possibly affected
            self.assertEqual(f["CVE-2099-9102"]["verdict"], "possibly-affected")
            self.assertEqual(f["CVE-2099-9102"]["effective_severity"], "critical")
            # the release's own line overrides the family-wide undetermined
            self.assertEqual(f["CVE-2099-9103"]["verdict"], "affected")
            self.assertNotIn("distro_note", f["CVE-2099-9103"]["explanation"])
            # not affected in this release: no finding
            self.assertNotIn("CVE-2099-9104", f)
            # unimportant urgency: the existing negligible cap
            self.assertEqual(f["CVE-2099-9105"]["effective_severity"], "low")
            # end-of-life: shown, not capped
            q = f["CVE-2099-9106"]
            self.assertEqual((q["verdict"], q["effective_severity"]), ("affected", "critical"))
            self.assertIn("no longer receives security support", q["explanation"])
            # no-dsa with a fix available: upgrade is still the action, severity capped
            u = f["CVE-2099-9107"]
            self.assertEqual((u["fix_version"], u["effective_severity"]), ("1.2-2", "medium"))
            self.assertEqual(json.loads(u["remediation"])["action"], "upgrade-package")
            # the query dimension
            from fleetvuln.query import finding_stats
            st = finding_stats(db, ["distro_status"], [], [])
            got = {g["distro_status"]: g["count"] for g in st["groups"]}
            self.assertEqual(got.get("ignored"), 1)
            self.assertEqual(got.get("undetermined"), 1)

    def test_policy_cap_can_be_turned_off(self):
        from fleetvuln import policy
        with TempDir() as tmp:
            db, src, _ = build(tmp)
            src.sync(log=lambda m: None)
            p = policy.load_policy(db)
            p["defaults"]["distro_no_dsa_cap"] = None
            db.set_config("policy", p, HUMAN)
            runner.correlate(db, log=lambda m: None)
            self.assertEqual(findings(db)["CVE-2099-9101"]["effective_severity"], "critical")

    def test_changed_notes_are_re_evaluated_by_the_delta_pass(self):
        with TempDir() as tmp:
            db, src, path = build(tmp)
            src.sync(log=lambda m: None)
            runner.correlate(db, log=lambda m: None)
            self.assertEqual(findings(db)["CVE-2099-9101"]["priority"], "P4")
            mark = db.one("SELECT value FROM counter WHERE name='seq'")["value"]
            res = src.sync(log=lambda m: None)  # same file: nothing changes, nothing is marked
            self.assertEqual((res["changed"], res["vulns"]), (0, 0))
            with open(path, "w") as fh:
                fh.write(TRACKER.replace("[bookworm] - zlibx <ignored> (minizip not built)\n", ""))
            res = src.sync(log=lambda m: None)
            self.assertEqual(res["vulns"], 1)
            runner.correlate(db, since_seq=mark, log=lambda m: None)
            z = findings(db)["CVE-2099-9101"]
            self.assertEqual((z["effective_severity"], z["priority"]), ("critical", "P2"))
            self.assertNotIn("distro_note", z["explanation"])

    def test_skipped_without_debian_hosts(self):
        with TempDir() as tmp:
            db = make_db(tmp)
            src = dt.DebianTrackerSource(db, {"url": "file:///nonexistent"}, Fetcher(offline=True), tmp)
            self.assertIn("skipped", src.sync(log=lambda m: None))

    def test_truncated_file_is_refused_unless_full(self):
        with TempDir() as tmp:
            db, src, path = build(tmp)
            src.sync(log=lambda m: None)
            stored = db.one("SELECT COUNT(*) n FROM distro_notes")["n"]
            old = dt.SHRINK_MIN_ROWS
            dt.SHRINK_MIN_ROWS = 2
            try:
                with open(path, "w") as fh:
                    fh.write(TRACKER.split("CVE-2099-9103")[0])  # a truncated download
                with self.assertRaises(FeedError) as cm:
                    src.sync(log=lambda m: None)
                self.assertIn("--full", str(cm.exception))
                self.assertEqual(db.one("SELECT COUNT(*) n FROM distro_notes")["n"], stored)  # nothing applied
                st = src.state()
                self.assertEqual(st["status"], "error")
                self.assertIn("truncated", st["error"])
                res = src.sync(full=True, log=lambda m: None)  # the admin accepts it deliberately
                self.assertLess(res["rows"], stored)
            finally:
                dt.SHRINK_MIN_ROWS = old

    def test_row_cap(self):
        with TempDir() as tmp:
            db, src, _ = build(tmp)
            old = dt.MAX_ROWS
            dt.MAX_ROWS = 3
            try:
                with self.assertRaises(FeedError):
                    src.sync(log=lambda m: None)
            finally:
                dt.MAX_ROWS = old
            self.assertEqual(db.one("SELECT COUNT(*) n FROM distro_notes")["n"], 0)


class ConditionalDownloadTest(unittest.TestCase):
    """ETag + gzip transfer encoding against a local HTTP server."""

    def setUp(self):
        body = gzip.compress(TRACKER.encode())
        hits = self.hits = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.headers.get("If-None-Match"))
                if self.headers.get("If-None-Match") == '"v1"':
                    self.send_response(304)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("ETag", '"v1"')
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}/list"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_etag_and_gzip(self):
        with TempDir() as tmp:
            db, _, _ = build(tmp)
            src = dt.DebianTrackerSource(db, {"url": self.url}, Fetcher(retries=1), tmp)
            r1 = src.sync(log=lambda m: None)
            self.assertEqual((r1["mode"], r1["etag"]), ("full", '"v1"'))
            self.assertGreater(r1["rows"], 5)
            r2 = src.sync(log=lambda m: None)
            self.assertEqual(r2["mode"], "unchanged")
            self.assertEqual(self.hits, [None, '"v1"'])
            r3 = src.sync(full=True, log=lambda m: None)  # --full ignores the ETag
            self.assertEqual(r3["mode"], "full")
            self.assertFalse([x for x in os.listdir(tmp) if x.startswith("debian-cve-list")])

    def test_gzip_bomb_is_bounded(self):
        with TempDir() as tmp:
            old = base.MAX_DECOMPRESSED
            base.MAX_DECOMPRESSED = 100
            try:
                with self.assertRaises(FeedError):
                    Fetcher(retries=1).download(self.url, os.path.join(tmp, "x"), accept_gzip=True)
            finally:
                base.MAX_DECOMPRESSED = old
            self.assertEqual(os.listdir(tmp), [])


if __name__ == "__main__":
    unittest.main()
