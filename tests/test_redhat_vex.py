"""Red Hat CSAF/VEX: document parsing, bootstrap, signed deltas, and vendor statements in correlation."""
import gzip
import http.server
import io
import json
import os
import tarfile
import threading
import unittest

from helpers import TempDir, aff, make_db, osv, rpm
from test_openpgp import Key

from fleetvuln import inventory
from fleetvuln.briefing import coverage
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM
from fleetvuln.feeds import redhat_vex as rv
from fleetvuln.feeds.base import FeedError, Fetcher
from fleetvuln.feeds.osv import OSVSource

CRIT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def csaf(cve, statuses, remediations=(), flags=(), modified="2099-02-01T00:00:00+00:00", impact="Important"):
    ids = [p for ps in statuses.values() for p in ps]
    return {"document": {"aggregate_severity": {"text": "Important"},
                         "tracking": {"id": cve, "current_release_date": modified}},
            "vulnerabilities": [{
                "cve": cve, "title": f"pkg: flaw {cve}", "release_date": "2099-01-15T00:00:00+00:00",
                "notes": [{"category": "description", "text": f"A flaw ({cve})."}],
                "product_status": statuses,
                "remediations": [{"category": c, "details": d, "product_ids": p} for c, d, p in remediations],
                "flags": [{"label": lab, "product_ids": p} for lab, p in flags],
                "threats": [{"category": "impact", "details": impact, "product_ids": ids}],
                "scores": [{"cvss_v3": {"vectorString": CRIT}, "products": ids}]}]}


def P(major, comp):
    return f"red_hat_enterprise_linux_{major}:{comp}"


DOCS = [
    csaf("CVE-2099-7001", {"known_affected": [P(9, "libalpha"), P(9, "libalpha.src"), P(8, "libalpha.src")]},
         [("workaround", "Disable the frobnicator module.", [P(9, "libalpha.src")]),  # listed first, as Red Hat does
          ("workaround", "Mitigation for this issue is either not available or the currently available options do "
                         "not meet the Red Hat Product Security criteria", [P(8, "libalpha.src")]),
          ("none_available", "Fix deferred", [P(9, "libalpha"), P(9, "libalpha.src")]),
          ("none_available", "Affected", [P(8, "libalpha.src")])]),
    csaf("CVE-2099-7002", {"known_affected": [P(9, "libbeta.src")]},
         [("no_fix_planned", "Will not fix", [P(9, "libbeta.src")])]),
    csaf("CVE-2099-7003", {"known_affected": [P(9, "libgamma.src")]},
         [("no_fix_planned", "Out of support scope", [P(9, "libgamma.src")])]),
    csaf("CVE-2099-7004", {"under_investigation": [P(9, "libdelta.src")]}),
    csaf("CVE-2099-7005", {"known_not_affected": [P(9, "libeps.src")]},
         flags=[("vulnerable_code_not_present", [P(9, "libeps.src")])]),
    csaf("CVE-2099-7006", {"known_affected": [P(9, "libzeta.src"), P(10, "rhel10/some-flatpak")]},
         [("none_available", "Affected", [P(9, "libzeta.src")])]),
    # the host's own distribution has a statement: it wins over the vendor's
    csaf("CVE-2099-7007", {"known_affected": [P(9, "libeta.src")]},
         [("none_available", "Affected", [P(9, "libeta.src")])]),
    # a module without a source entry: binaries are used
    csaf("CVE-2099-7008", {"known_affected": [P(9, "libtheta-devel::libtheta:1")]},
         [("none_available", "Affected", [P(9, "libtheta-devel::libtheta:1")])]),
    # rated Low by Red Hat: capped by vendor_low_impact_cap
    csaf("CVE-2099-7009", {"known_affected": [P(9, "libiota.src")]},
         [("none_available", "Affected", [P(9, "libiota.src")])], impact="Low"),
]
PKGS = [rpm("libalpha", "1.0-1.el9"), rpm("libbeta", "2.0-1.el9"), rpm("libgamma", "3.0-1.el9"),
        rpm("libdelta", "4.0-1.el9"), rpm("libeps", "5.0-1.el9"), rpm("libzeta", "6.0-1.el9"),
        rpm("libeta", "7.0-2.el9"), rpm("libtheta-devel", "8.0-1.el9", source="libtheta"), rpm("libiota", "9.0-1.el9")]


def host(db, hid, os_id, version):
    m = {"host": {"hostname": hid, "machine_id": f"mid-{hid}"}, "os": {"id": os_id, "version_id": version},
         "components": [dict(p, version=p["version"].replace("el9", f"el{version.split('.')[0]}")) for p in PKGS]}
    inventory.ingest(db, m, SYSTEM, host_id=hid)


def tar_of(docs, path):
    with tarfile.open(path, "w") as tf:
        for d in docs:
            data = json.dumps(d).encode()
            ti = tarfile.TarInfo(f"2099/{d['vulnerabilities'][0]['cve'].lower()}.json")
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        junk = b"not json"
        ti = tarfile.TarInfo("2099/cve-2099-7999.json")
        ti.size = len(junk)
        tf.addfile(ti, io.BytesIO(junk))
    return path


def findings(db, hid):
    return {r["vuln_id"]: r for r in db.q("SELECT * FROM findings WHERE host_id=?", (hid,))}


class ParseTest(unittest.TestCase):
    def test_doc_rows(self):
        cve, rows, fields, mod = rv.doc_rows(DOCS[0])
        self.assertEqual((cve, mod), ("CVE-2099-7001", "2099-02-01T00:00:00"))
        got = {(r["ecosystem"], r["package"]): r["meta"]["vendor_status"] for r in rows}
        self.assertEqual(got, {("RHEL:9", "libalpha"): "fix-deferred", ("RHEL:8", "libalpha"): "affected"})
        meta = {r["ecosystem"]: r["meta"] for r in rows}
        self.assertEqual(meta["RHEL:9"]["workaround"], "Disable the frobnicator module.")
        self.assertNotIn("workaround", meta["RHEL:8"])  # Red Hat's "no mitigation" boilerplate is not one
        self.assertEqual(fields["distro_priority"], {"Red Hat": "Important"})
        self.assertEqual(fields["cvss_vector"], CRIT)
        self.assertEqual(rv.doc_rows(DOCS[4])[1][0]["meta"]["detail"], "vulnerable code not present")
        self.assertEqual([r["package"] for r in rv.doc_rows(DOCS[5])[1]], ["libzeta"])  # flatpak ignored
        self.assertEqual([r["package"] for r in rv.doc_rows(DOCS[7])[1]], ["libtheta-devel"])
        for bad in ({}, {"vulnerabilities": "x"}, [1]):
            with self.assertRaises(ValueError):
                rv.doc_rows(bad)
        self.assertIsNone(rv.doc_rows(csaf("not-a-cve", {}))[0])


class CorrelationTest(unittest.TestCase):
    def build(self, tmp):
        db = make_db(tmp)
        host(db, "rocky9", "rocky", "9.4")
        host(db, "rhel8", "rhel", "8.10")
        o = OSVSource(db, {"store_all_releases": True}, Fetcher(offline=True), tmp)
        o.import_record(osv("RLSA-2099:7007", ["CVE-2099-7007"], [aff("Rocky Linux:9", "libeta", "7.0-2.el9")]))
        o.mark_families_synced()
        src = rv.RedHatVEXSource(db, {}, Fetcher(offline=True), tmp)
        res = src.import_archive(tar_of(DOCS, os.path.join(tmp, "vex.tar")), log=lambda m: None)
        self.assertEqual((res["documents"], res["errors"]), (10, 1))
        self.assertEqual(res["cursor"], "2099-01-31T00:00:00")
        runner.correlate(db, log=lambda m: None)
        return db

    def test_vendor_statements_on_a_rebuild_and_on_rhel(self):
        with TempDir() as tmp:
            db = self.build(tmp)
            f = findings(db, "rocky9")
            got = {v: (r["verdict"], r["effective_severity"], json.loads(r["remediation"] or "{}").get("distro_status"))
                   for v, r in f.items()}
            self.assertEqual(got["CVE-2099-7001"], ("affected", "medium", "fix-deferred"))      # capped
            self.assertEqual(got["CVE-2099-7002"], ("affected", "medium", "will-not-fix"))      # capped
            self.assertEqual(got["CVE-2099-7003"], ("affected", "critical", "out-of-support"))  # shown, not capped
            self.assertEqual(got["CVE-2099-7004"][0], "possibly-affected")
            self.assertNotIn("CVE-2099-7005", f)                                                # not affected
            self.assertEqual(got["CVE-2099-7006"], ("affected", "critical", "affected"))
            self.assertNotIn("CVE-2099-7007", f)  # Rocky's own advisory says fixed: it wins
            self.assertEqual(got["CVE-2099-7009"], ("affected", "low", "affected"))  # Red Hat rates it Low
            self.assertIn("vendor_low_impact_cap", f["CVE-2099-7009"]["explanation"])
            self.assertEqual(got["CVE-2099-7008"][0], "affected")
            rem = json.loads(f["CVE-2099-7001"]["remediation"])
            self.assertEqual(rem["vendor_mitigation"], "Disable the frobnicator module.")
            e = json.loads(f["CVE-2099-7006"]["explanation"])
            self.assertEqual(e["confidence"], "medium")
            self.assertIn("rebuilds its sources", " ".join(e["notes"]))
            self.assertEqual(e["distro_note"]["source"], "redhat-vex")
            # RHEL 8 gets only the RHEL 8 statement, with full confidence
            r8 = findings(db, "rhel8")
            self.assertEqual(set(r8), {"CVE-2099-7001"})
            self.assertEqual(json.loads(r8["CVE-2099-7001"]["explanation"])["confidence"], "high")
            from fleetvuln.query import finding_stats
            st = finding_stats(db, ["distro_status"], ["f.host_id=?"], ["rocky9"])
            self.assertEqual({g["distro_status"]: g["count"] for g in st["groups"]}.get("fix-deferred"), 1)


    def test_low_impact_cap_can_be_turned_off(self):
        from fleetvuln import policy
        from helpers import HUMAN
        with TempDir() as tmp:
            db = self.build(tmp)
            p = policy.load_policy(db)
            p["defaults"]["vendor_low_impact_cap"] = None
            db.set_config("policy", p, HUMAN)
            runner.correlate(db, log=lambda m: None)
            # still one step above Red Hat's 'Low' by the general rule (distro_rating_max_steps)
            self.assertEqual(findings(db, "rocky9")["CVE-2099-7009"]["effective_severity"], "medium")
            p["defaults"]["distro_rating_max_steps"] = None
            db.set_config("policy", p, HUMAN)
            runner.correlate(db, log=lambda m: None)
            self.assertEqual(findings(db, "rocky9")["CVE-2099-7009"]["effective_severity"], "critical")


class DeltaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key, cls.other = Key(), Key()

    def serve(self, files, served=None):
        served = served if served is not None else []
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = files.get(self.path)
                self.send_response(200 if body is not None else 404)
                if body is not None and "gzip" in (self.headers.get("Accept-Encoding") or ""):
                    body = gzip.compress(body)  # as Red Hat does: documents are sent gzip-encoded on request
                    self.send_header("Content-Encoding", "gzip")
                    served.append(self.path)
                self.end_headers()
                if body is not None:
                    self.wfile.write(body)

            def log_message(self, *a):
                pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return f"http://127.0.0.1:{srv.server_address[1]}/vex"

    def test_signed_delta_bad_signature_and_deletion(self):
        with TempDir() as tmp:
            db = make_db(tmp)
            host(db, "rocky9", "rocky", "9.4")
            keyfile = os.path.join(tmp, "key.asc")
            with open(keyfile, "w") as fh:
                fh.write(self.key.armored)
            cfg = {"key_file": keyfile, "key_fingerprint": self.key.fp}
            src = rv.RedHatVEXSource(db, cfg, Fetcher(offline=True), tmp)
            # not bootstrapped: says so, in the feed state and in the briefing coverage
            self.assertIn("skipped", src.sync(log=lambda m: None))
            self.assertEqual(src.state()["status"], "not-bootstrapped")
            self.assertTrue([x for x in coverage(db)["feeds_never_synced"] if x["feed"] == "redhat-vex"])
            with open(tar_of(DOCS[:2], os.path.join(tmp, "vex.tar")), "rb") as fh:  # bootstrap from stdin
                src.import_archive("-", log=lambda m: None, stream=fh)
            runner.correlate(db, log=lambda m: None)
            self.assertIn("CVE-2099-7001", findings(db, "rocky9"))
            new = json.dumps(DOCS[5]).encode()        # a new statement, properly signed
            forged = json.dumps(DOCS[3]).encode()      # signed by another key
            files = {
                "/vex/changes.csv": b'"2099/cve-2099-7004.json","2099-02-03T00:00:00+00:00"\n'
                                    b'"2099/cve-2099-7006.json","2099-02-02T00:00:00+00:00"\n'
                                    b'"../../etc/passwd","2099-02-02T00:00:00+00:00"\n',
                "/vex/deletions.csv": b'"2099/cve-2099-7001.json","2099-02-02T12:00:00+00:00"\n',
                "/vex/2099/cve-2099-7006.json": new, "/vex/2099/cve-2099-7006.json.asc": self.key.sign(new).encode(),
                "/vex/2099/cve-2099-7004.json": forged,
                "/vex/2099/cve-2099-7004.json.asc": self.other.sign(forged, issuer_fp=self.key.fp).encode(),
            }
            served: list = []
            base = self.serve(files, served)
            src = rv.RedHatVEXSource(db, dict(cfg, base_url=base), Fetcher(retries=1), tmp)
            res = src.sync(log=lambda m: None)
            # 2 changed documents + the broken one from the archive, which is owed since the bootstrap
            self.assertEqual((res["fetched"], res["retried"], res["changed"], res["failed"], res["bad_signatures"],
                              res["withdrawn"]), (3, 1, 1, 2, 1, 1))
            st = src.state()
            self.assertEqual(st["status"], "partial")
            self.assertIn("signature", st["error"])
            self.assertIn("/vex/2099/cve-2099-7006.json", served)  # the document came gzip-encoded
            self.assertEqual(st["cursor"], "2099-02-03T00:00:00")  # failures are owed, they do not hold the cursor
            owed = {p["path"]: p["attempts"] for p in json.loads(st["stats"])["pending_docs"]}
            self.assertEqual(owed, {"2099/cve-2099-7004.json": 1, "2099/cve-2099-7999.json": 2})
            self.assertIsNone(db.one("SELECT 1 FROM advisories WHERE id='redhat-vex:CVE-2099-7004'"))
            runner.correlate(db, log=lambda m: None)
            f = findings(db, "rocky9")
            self.assertEqual(f["CVE-2099-7006"]["verdict"], "affected")
            self.assertEqual(f["CVE-2099-7001"]["verdict"], "not-affected")  # withdrawn statement
            # the next sync fetches only what is owed; once properly signed, it is applied and no longer owed
            files["/vex/changes.csv"] = files["/vex/deletions.csv"] = b""
            files["/vex/2099/cve-2099-7004.json.asc"] = self.key.sign(forged).encode()
            res = src.sync(log=lambda m: None)
            self.assertEqual((res["fetched"], res["changed"], res["failed"]), (2, 1, 1))
            owed = {p["path"]: p["attempts"] for p in json.loads(src.state()["stats"])["pending_docs"]}
            self.assertEqual(owed, {"2099/cve-2099-7999.json": 3})

    def test_oversize_document_is_listed_not_dropped(self):
        with TempDir() as tmp:
            db = make_db(tmp)
            host(db, "rocky9", "rocky", "9.4")
            keyfile = os.path.join(tmp, "key.asc")
            with open(keyfile, "w") as fh:
                fh.write(self.key.armored)
            big = dict(DOCS[5], product_tree={"pad": "x" * (2 << 20)})
            data = json.dumps(big).encode()
            base = self.serve({"/vex/changes.csv": b'"2099/cve-2099-7006.json","2099-02-02T00:00:00+00:00"\n',
                               "/vex/deletions.csv": b"", "/vex/2099/cve-2099-7006.json": data,
                               "/vex/2099/cve-2099-7006.json.asc": self.key.sign(data).encode()})
            cfg = {"key_file": keyfile, "key_fingerprint": self.key.fp, "base_url": base, "max_document_mb": 1}
            src = rv.RedHatVEXSource(db, cfg, Fetcher(retries=1), tmp)
            src.save_state(cursor="2099-01-01T00:00:00")
            res = src.sync(log=lambda m: None)
            st = src.state()
            self.assertEqual((res["changed"], res["oversize"], st["status"]), (0, 1, "partial"))
            self.assertIn("max_document_mb", st["error"])
            self.assertEqual(src.sync(log=lambda m: None)["fetched"], 0)  # not downloaded again every cycle
            src = rv.RedHatVEXSource(db, dict(cfg, max_document_mb=8), Fetcher(retries=1), tmp)
            res = src.sync(full=True, log=lambda m: None)  # after raising the limit: --full fetches it again
            self.assertEqual((res["changed"], res["oversize"], src.state()["status"]), (1, 0, "ok"))

    def test_too_far_behind(self):
        with TempDir() as tmp:
            db = make_db(tmp)
            host(db, "rocky9", "rocky", "9.4")
            base = self.serve({"/vex/changes.csv": b"".join(
                f'"2099/cve-2099-{10000 + i}.json","2099-03-01T00:00:00+00:00"\n'.encode() for i in range(30)),
                "/vex/deletions.csv": b""})
            src = rv.RedHatVEXSource(db, {"base_url": base}, Fetcher(retries=1), tmp)
            src.save_state(cursor="2099-01-01T00:00:00")
            old = rv.MAX_DELTA
            rv.MAX_DELTA = 10
            try:
                with self.assertRaises(FeedError):
                    src.sync(log=lambda m: None)
            finally:
                rv.MAX_DELTA = old
            self.assertIn("re-bootstrap", src.state()["error"])


if __name__ == "__main__":
    unittest.main()
