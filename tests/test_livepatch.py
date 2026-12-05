"""Kernel live patches (#44): reported by the collector, noted on kernel findings and in the coverage."""
import json
import unittest

from helpers import TempDir, aff, make_db, osv

from fleetvuln import inventory
from fleetvuln.briefing import coverage
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM
from fleetvuln.feeds.base import Fetcher
from fleetvuln.feeds.osv import OSVSource


def host_text(name, livepatch=None):
    lines = ["#fleetvuln-inventory 1", f"M\thostname\t{name}", f"M\tmachine_id\tmid-{name}",
             "M\tos.id\tdebian", "M\tos.version_id\t12",
             "M\tkernel.release\t6.1.0-28-amd64", "M\tkernel.version\t#1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1",
             "P\tdeb\tlinux-image-6.1.0-28-amd64\t6.1.119-1\tlinux-signed-amd64 (6.1.119+1)\tamd64"]
    if livepatch:
        lines.append(f"M\tfact.livepatch\t{livepatch}")
    return "\n".join(lines) + "\n"


class LivepatchTest(unittest.TestCase):
    def test_note_and_coverage(self):
        with TempDir() as tmp:
            db = make_db(tmp)
            inventory.ingest_text(db, host_text("syn-lp", "lkp_Debian_6_1_0_28_99"), SYSTEM, host_id="syn-lp")
            inventory.ingest_text(db, host_text("syn-plain"), SYSTEM, host_id="syn-plain")
            o = OSVSource(db, {}, Fetcher(offline=True), tmp)
            o.import_record(osv("DEBIAN-CVE-2099-7101", ["CVE-2099-7101"], [aff("Debian:12", "linux")]))
            o.mark_families_synced()
            runner.correlate(db, log=lambda m: None)
            notes = {r["host_id"]: " ".join(json.loads(r["explanation"])["notes"])
                     for r in db.q("SELECT * FROM findings WHERE vuln_id='CVE-2099-7101'")}
            self.assertIn("live patches are loaded", notes["syn-lp"])
            self.assertNotIn("live patches", notes["syn-plain"])
            v = {r["host_id"]: r["verdict"] for r in db.q("SELECT * FROM findings WHERE vuln_id='CVE-2099-7101'")}
            self.assertEqual(v, {"syn-lp": "affected", "syn-plain": "affected"})  # not closed automatically
            cov = coverage(db)["livepatched_hosts"]
            self.assertEqual([(c["host"], c["patches"]) for c in cov], [("syn-lp", "lkp_Debian_6_1_0_28_99")])


if __name__ == "__main__":
    unittest.main()
