"""A malicious package (OpenSSF malicious-packages, OSV MAL-*) is a possible compromise: P1 whatever the exposure."""
import unittest

from helpers import HUMAN, TempDir, aff, make_db, osv
from test_lockfiles import block

from fleetvuln import config, inventory
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM, loads
from fleetvuln.feeds.base import Fetcher
from fleetvuln.feeds.osv import OSVSource


def text():
    lines = ["#fleetvuln-inventory 1", "M\thostname\tsyn-dev", "M\tmachine_id\tmid-syn-dev", "M\tos.id\tdebian",
             "M\tos.version_id\t12", "M\taddresses\t192.0.2.81", "M\texposure\t1"]  # nothing listens
    lines += block("package-lock.json", "/srv/syn-tool/package-lock.json",
                   {"lockfileVersion": 3, "packages": {"node_modules/syn-evil": {"version": "1.0.3"},
                                                       "node_modules/syn-colors": {"version": "2.0.0"},
                                                       "node_modules/syn-ok": {"version": "1.0.0"}}},
                   ["syn-evil", "syn-colors", "syn-ok"])
    return "\n".join(lines) + "\n"


class MaliciousTest(unittest.TestCase):
    def test_p1_whatever_the_exposure(self):
        with TempDir() as tmp:
            db = make_db(tmp)
            config.apply(db, {"hosts": [{"id": "syn-dev"}]}, HUMAN)
            inventory.ingest_text(db, text(), SYSTEM, host_id="syn-dev")
            o = OSVSource(db, {}, Fetcher(offline=True), tmp)
            o.import_record(osv("MAL-2099-1", [], [aff("npm", "syn-evil", versions=["1.0.3"])],
                                summary="Malicious code in syn-evil (npm)"))
            # a hijacked release published as a GHSA, recognised by its OpenSSF summary
            o.import_record(osv("GHSA-syn-mal1", [], [aff("npm", "syn-colors", versions=["2.0.0"])],
                                summary="Malicious code in syn-colors (npm)"))
            # an ordinary unscored flaw on the same unexposed host stays low
            o.import_record(osv("GHSA-syn-ok1", ["CVE-2099-7701"], [aff("npm", "syn-ok", fixed="1.0.1")]))
            o.mark_families_synced()
            runner.correlate(db, log=lambda m: None)
            f = {r["vuln_id"]: r for r in db.q("SELECT * FROM findings")}
            self.assertEqual(f["MAL-2099-1"]["priority"], "P1")
            self.assertEqual(f["GHSA-syn-mal1"]["priority"], "P1")
            self.assertNotEqual(f["CVE-2099-7701"]["priority"], "P1")
            notes = loads(f["MAL-2099-1"]["explanation"])["notes"]
            self.assertTrue(any("possibly compromised" in n and n.endswith("(malicious)") for n in notes))
            esc = {r["subject"] for r in db.q("SELECT subject FROM escalations WHERE rule='malicious-package'")}
            self.assertEqual(len(esc), 2)


if __name__ == "__main__":
    unittest.main()
