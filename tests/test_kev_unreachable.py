"""A KEV flaw the collected facts show no internet path to is P2 with a note, not P1 (counterpart of feature-off)."""
import unittest

from helpers import HUMAN, TempDir, aff, make_db, osv

from fleetvuln import config, inventory
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM, loads
from fleetvuln.feeds.base import Fetcher
from fleetvuln.feeds.osv import OSVSource

NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def text():
    return "\n".join([
        "#fleetvuln-inventory 1", "M\thostname\tsyn-kevu", "M\tmachine_id\tmid-syn-kevu",
        "M\tos.id\tdebian", "M\tos.version_id\t12", "M\taddresses\t203.0.113.31",
        "P\tdeb\tnginx-core\t1.22.1-9\tnginx\tamd64",
        "P\tdeb\topenssh-client\t1:9.2p1-2\topenssh\tamd64",
        "M\texposure\t1", "S\ttcp\t0.0.0.0\t443\t/usr/sbin/nginx\tnginx\tnginx-core"]) + "\n"


class KevUnreachableTest(unittest.TestCase):
    def test_kev_unreachable_is_p2(self):
        with TempDir() as tmp:
            db = make_db(tmp)
            config.apply(db, {"hosts": [{"id": "syn-kevu", "labels": {"exposure": "internet"}}]}, HUMAN)
            inventory.ingest_text(db, text(), SYSTEM, host_id="syn-kevu")
            o = OSVSource(db, {}, Fetcher(offline=True), tmp)
            o.import_record(osv("DEBIAN-CVE-2099-7330", ["CVE-2099-7330"], [aff("Debian:12", "openssh")], severity=NET))
            o.import_record(osv("DEBIAN-CVE-2099-7331", ["CVE-2099-7331"], [aff("Debian:12", "nginx")], severity=NET))
            o.mark_families_synced()
            with db.tx() as c:
                c.execute("UPDATE vulns SET kev=1")
            runner.correlate(db, log=lambda m: None)
            client = db.one("SELECT * FROM findings WHERE vuln_id='CVE-2099-7330' AND component_key LIKE '%client%'")
            server = db.one("SELECT * FROM findings WHERE vuln_id='CVE-2099-7331'")
            self.assertEqual(client["priority"], "P2")
            self.assertTrue(any(n.endswith("(ruled out)") for n in loads(client["explanation"])["notes"]))
            self.assertEqual(server["priority"], "P1")
            esc = db.q("SELECT subject FROM escalations WHERE rule='known-exploited'")
            self.assertEqual(len(esc), 1)  # the nginx one only


if __name__ == "__main__":
    unittest.main()
