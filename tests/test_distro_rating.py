"""The distribution's own rating bounds the priority (#39): CVSS alone does not lift a finding far above it."""
import unittest

from helpers import HUMAN, TempDir, aff, make_db, osv

from fleetvuln import config, inventory, policy
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM
from fleetvuln.feeds.base import Fetcher
from fleetvuln.feeds.osv import OSVSource

CRIT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def ubuntu_rec(cid, pkg, ubuntu_priority):
    rec = osv(f"UBUNTU-{cid}", [cid], [aff("Ubuntu:24.04:LTS", pkg)], severity=CRIT)
    rec["severity"].append({"type": "Ubuntu", "score": ubuntu_priority})
    return rec


class DistroRatingTest(unittest.TestCase):
    def build(self, tmp, extra_policy=None):
        db = make_db(tmp)
        from helpers import LABEL_INTERNET_RULES
        from fleetvuln.policy import deep_merge
        pol = {"hosts": [{"id": "syn-noble", "labels": {"exposure": "internet"}}],
               "policy": deep_merge(LABEL_INTERNET_RULES, extra_policy or {})}
        config.apply(db, pol, HUMAN)
        pk = [{"class": "package", "pkg_type": "deb", "name": n, "version": "1.0-1", "source_name": n,
               "source_version": "1.0-1", "arch": "amd64"} for n in ("libmed", "libcrit", "libkev", "libwatch", "libnone")]
        inventory.ingest(db, {"host": {"hostname": "syn-noble", "machine_id": "mid-syn-noble"},
                              "os": {"id": "ubuntu", "version_id": "24.04"}, "components": pk}, SYSTEM,
                         host_id="syn-noble")
        o = OSVSource(db, {}, Fetcher(offline=True), tmp)
        o.import_record(ubuntu_rec("CVE-2099-8001", "libmed", "medium"))
        o.import_record(ubuntu_rec("CVE-2099-8002", "libcrit", "critical"))
        o.import_record(ubuntu_rec("CVE-2099-8003", "libkev", "medium"))
        o.import_record(ubuntu_rec("CVE-2099-8004", "libwatch", "medium"))
        o.import_record(osv("UBUNTU-CVE-2099-8005", ["CVE-2099-8005"], [aff("Ubuntu:24.04:LTS", "libnone")],
                            severity=CRIT))  # not rated by the distribution
        o.mark_families_synced()
        with db.tx() as c:
            c.execute("UPDATE vulns SET kev=1 WHERE id='CVE-2099-8003'")
        runner.correlate(db, log=lambda m: None)
        return db

    def got(self, db):
        return {r["vuln_id"]: (r["effective_severity"], r["priority"])
                for r in db.q("SELECT * FROM findings WHERE host_id='syn-noble'")}

    def test_default_cap(self):
        with TempDir() as tmp:
            db = self.build(tmp, {"defaults": {"watch": {"vulns": ["CVE-2099-8004"], "components": []}}})
            g = self.got(db)
            self.assertEqual(g["CVE-2099-8001"], ("high", "P2"))       # Ubuntu medium: at most one step above
            self.assertEqual(g["CVE-2099-8002"], ("critical", "P1"))   # Ubuntu agrees: unchanged
            self.assertEqual(g["CVE-2099-8003"], ("critical", "P1"))   # KEV lifts it
            self.assertEqual(g["CVE-2099-8004"][0], "critical")        # watched lifts it
            self.assertEqual(g["CVE-2099-8005"], ("critical", "P1"))   # no distribution rating: CVSS as before
            esc = {r["subject"] for r in db.q("SELECT subject FROM escalations WHERE rule='critical-internet'")}
            self.assertFalse(any("libmed" in s for s in esc))          # no escalation from CVSS alone
            note = db.one("SELECT explanation FROM findings WHERE vuln_id='CVE-2099-8001'")["explanation"]
            self.assertIn("distro_rating_max_steps", note)

    def test_off_and_conditions(self):
        with TempDir() as tmp:
            pol = {"defaults": {"distro_rating_max_steps": None, "priority_rules": [
                {"if": {"max_distro_priority": "medium"}, "priority": "P4"},
                {"if": {"min_distro_priority": "critical"}, "priority": "P1"},
                {"if": {}, "priority": "P3"}]}}
            self.assertEqual(policy.validate_policy(pol), [])
            db = self.build(tmp, pol)
            g = self.got(db)
            self.assertEqual(g["CVE-2099-8001"], ("critical", "P4"))   # cap off; rule on the rating
            self.assertEqual(g["CVE-2099-8002"][1], "P1")
            self.assertEqual(g["CVE-2099-8005"][1], "P3")              # unrated: neither condition holds

    def test_validation(self):
        bad = {"defaults": {"distro_rating_max_steps": 7,
                            "priority_rules": [{"if": {"min_distro_priority": "urgent"}, "priority": "P1"}]}}
        errs = policy.validate_policy(bad)
        self.assertEqual(len(errs), 2, errs)


if __name__ == "__main__":
    unittest.main()
