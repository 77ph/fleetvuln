"""Escalations: one per decision (remediation unit on a host), answered with it (#40)."""
import tempfile
import unittest

from helpers import LABEL_INTERNET_RULES, aff, make_db, osv

from fleetvuln.feeds.osv import OSVSource


class EscalationPerUnitTest(unittest.TestCase):
    """Issue #40: one escalation per decision (remediation unit on a host), answered with the unit."""

    def test_one_per_unit_answered_and_reopened(self):
        from helpers import AI, HUMAN
        from fleetvuln import config, inventory
        from fleetvuln.correlate import runner
        from fleetvuln.db import SYSTEM
        from fleetvuln.findings import Findings
        crit = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        with tempfile.TemporaryDirectory() as tmp:
            db = make_db(tmp)
            config.apply(db, {"hosts": [{"id": "syn-1", "labels": {"exposure": "internet"}}],
                              "policy": LABEL_INTERNET_RULES}, HUMAN)
            pk = [{"class": "package", "pkg_type": "deb", "name": n, "version": "1.0-1", "source_name": n,
                   "source_version": "1.0-1", "arch": "amd64"} for n in ("libunit", "libother")]
            inventory.ingest(db, {"host": {"hostname": "syn-1", "machine_id": "mid-syn-1"},
                                  "os": {"id": "debian", "version_id": "12"}, "components": pk}, SYSTEM, host_id="syn-1")
            src = OSVSource(db, {}, None, tmp)
            for i in range(5):  # five critical findings, no fix: one decision
                src.import_record(osv(f"DSA-E-{i}", [f"CVE-2099-{4000 + i}"], [aff("Debian:12", "libunit")], severity=crit))
            src.import_record(osv("DSA-E-9", ["CVE-2099-4900"], [aff("Debian:12", "libother")], severity=crit))
            src.mark_families_synced()
            runner.correlate(db, log=lambda m: None)

            def open_esc():
                return db.q("SELECT * FROM escalations WHERE state='open' ORDER BY id")
            esc = open_esc()
            self.assertEqual(len(esc), 2)                      # libunit and libother, not six
            unit_esc = next(e for e in esc if "libunit" in e["subject"])
            fs = Findings(db)
            self.assertEqual(len(fs.escalation_findings(unit_esc)), 5)
            ids = [r["id"] for r in db.q("SELECT id FROM findings f WHERE vuln_id LIKE 'CVE-2099-40%'")]
            for i, fid in enumerate(ids):                      # defer the unit: the escalation is answered
                fs.transition(AI, fid, "deferred", "waiting for the distribution's fix", "2099-12-31",
                              answer=i == len(ids) - 1)
            r = db.one("SELECT * FROM escalations WHERE id=?", (unit_esc["id"],))
            self.assertEqual(r["state"], "cleared")
            self.assertIn("5 deferred", r["clear_reason"])
            self.assertIn("waiting for the distribution's fix", r["clear_reason"])
            self.assertEqual(len(open_esc()), 1)               # libother still waits
            # a new critical finding in the same unit: the decision is owed again
            src.import_record(osv("DSA-E-5", ["CVE-2099-4005"], [aff("Debian:12", "libunit")], severity=crit))
            runner.correlate(db, log=lambda m: None)
            r = db.one("SELECT * FROM escalations WHERE id=?", (unit_esc["id"],))
            self.assertEqual((r["state"], r["reopens"]), ("open", 1))
            self.assertIn("CVE-2099-4005", r["reason"])
            self.assertEqual(db.one("SELECT COUNT(*) FROM escalations")[0], 2)

    def test_open_per_finding_escalation_is_kept_and_answered(self):
        from helpers import AI, HUMAN
        from fleetvuln import config, inventory
        from fleetvuln.correlate import runner
        from fleetvuln.db import SYSTEM
        from fleetvuln.findings import Findings
        crit = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        with tempfile.TemporaryDirectory() as tmp:
            db = make_db(tmp)
            config.apply(db, {"hosts": [{"id": "syn-1", "labels": {"exposure": "internet"}}],
                              "policy": LABEL_INTERNET_RULES}, HUMAN)
            inventory.ingest(db, {"host": {"hostname": "syn-1", "machine_id": "mid-syn-1"},
                                  "os": {"id": "debian", "version_id": "12"},
                                  "components": [{"class": "package", "pkg_type": "deb", "name": "libold",
                                                  "version": "1.0-1", "source_name": "libold",
                                                  "source_version": "1.0-1", "arch": "amd64"}]}, SYSTEM, host_id="syn-1")
            src = OSVSource(db, {}, None, tmp)
            src.import_record(osv("DSA-O-1", ["CVE-2099-4100"], [aff("Debian:12", "libold")], severity=crit))
            src.mark_families_synced()
            runner.correlate(db, log=lambda m: None)
            fid = db.one("SELECT id FROM findings")["id"]
            with db.tx() as c:  # as an older version raised it: per finding, no scope
                c.execute("UPDATE escalations SET dedupe_key=?, scope=NULL", (f"finding:{fid}:critical-internet",))
            runner.correlate(db, log=lambda m: None)
            self.assertEqual(db.one("SELECT COUNT(*) FROM escalations")[0], 1)  # no duplicate per unit
            Findings(db).transition(AI, fid, "deferred", "vendor fix expected", "2099-12-31")
            self.assertEqual(db.one("SELECT state FROM escalations")["state"], "cleared")


if __name__ == "__main__":
    unittest.main()


class EscalationRuleLapsedTest(unittest.TestCase):
    """An escalation whose rule no longer matches any of its pending findings lapses; it reopens when the rule
    matches again. The findings themselves stay open for triage."""

    def test_lapses_and_reopens(self):
        from helpers import HUMAN
        from fleetvuln import config, inventory
        from fleetvuln.correlate import runner
        from fleetvuln.db import SYSTEM
        from fleetvuln.findings import Findings
        crit = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        with tempfile.TemporaryDirectory() as tmp:
            db = make_db(tmp)

            def host(exposure):
                config.apply(db, {"hosts": [{"id": "syn-2", "labels": {"exposure": exposure}}],
                                  "policy": LABEL_INTERNET_RULES}, HUMAN)
            host("internet")
            pk = [{"class": "package", "pkg_type": "deb", "name": "liblapse", "version": "1.0-1",
                   "source_name": "liblapse", "source_version": "1.0-1", "arch": "amd64"}]
            inventory.ingest(db, {"host": {"hostname": "syn-2", "machine_id": "mid-syn-2"},
                                  "os": {"id": "debian", "version_id": "12"}, "components": pk}, SYSTEM, host_id="syn-2")
            src = OSVSource(db, {}, None, tmp)
            src.import_record(osv("DSA-L-1", ["CVE-2099-4950"], [aff("Debian:12", "liblapse")], severity=crit))
            src.mark_families_synced()
            runner.correlate(db, log=lambda m: None)
            e = db.one("SELECT * FROM escalations WHERE rule='critical-internet'")
            self.assertEqual(e["state"], "open")

            host("internal")  # 'critical-internet' no longer matches
            self.assertEqual(Findings(db).answer_escalations(), 1)
            r = db.one("SELECT * FROM escalations WHERE id=?", (e["id"],))
            self.assertEqual(r["state"], "cleared")
            self.assertIn("no longer applies", r["clear_reason"])
            f = db.one("SELECT * FROM findings WHERE vuln_id='CVE-2099-4950'")
            self.assertEqual(f["state"], "new")  # the finding is not touched

            # the rule matches again while the finding itself did not change: reopened all the same
            host("internet")
            runner.correlate(db, log=lambda m: None)
            r = db.one("SELECT * FROM escalations WHERE id=?", (e["id"],))
            self.assertEqual((r["state"], r["reopens"]), ("open", 1))

            # through correlation: lapses in the cycle, stays lapsed, reopens when the rule matches again
            host("internal")
            runner.correlate(db, log=lambda m: None)
            runner.correlate(db, log=lambda m: None)
            self.assertEqual(db.one("SELECT state FROM escalations WHERE id=?", (e["id"],))[0], "cleared")
            host("internet")
            runner.correlate(db, log=lambda m: None)
            r = db.one("SELECT * FROM escalations WHERE id=?", (e["id"],))
            self.assertEqual((r["state"], r["reopens"]), ("open", 2))
            self.assertEqual(db.one("SELECT COUNT(*) FROM escalations")[0], 1)
