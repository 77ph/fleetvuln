"""S8: nginx and PHP name their versions to anyone (server_tokens on, the default; expose_php = On, also the default
in php.ini-production). A reachable version-matched finding says so: scanners rank and match targets by banner."""
import os
import shutil
import subprocess
import unittest

from helpers import HUMAN, TempDir, aff, make_db, osv

from fleetvuln import config, inventory
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM, loads
from fleetvuln.feeds.base import Fetcher
from fleetvuln.feeds.osv import OSVSource

REMOTE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
COL = os.path.join(os.path.dirname(__file__), "..", "fleetvuln", "collectors", "collect.sh")


def text(facts):
    return "\n".join(["#fleetvuln-inventory 1", "M\thostname\tsyn-vs", "M\tmachine_id\tmid-syn-vs", "M\tos.id\tdebian",
                      "M\tos.version_id\t12", "M\taddresses\t203.0.113.86", "M\texposure\t1",
                      "P\tdeb\tnginx-core\t1.22.1-9\tnginx\tamd64", "P\tdeb\tphp8.2-fpm\t8.2.7-1\tphp8.2\tamd64",
                      "S\ttcp\t0.0.0.0\t443\t/usr/sbin/nginx\tnginx\tnginx-core\twww-data",
                      "M\tfact.php.fpm_pools\t8.2|/run/php/php8.2-fpm.sock|up|www-data",
                      "M\tfact.nginx.fastcgi\tunix:/run/php/php8.2-fpm.sock", "M\tfact.nginx.upstreams\tfastcgi"]
                     + [f"M\tfact.{k}\t{v}" for k, v in facts.items()]) + "\n"


class NoteTest(unittest.TestCase):
    def notes(self, facts):
        with TempDir() as tmp:
            db = make_db(tmp)
            config.apply(db, {"hosts": [{"id": "syn-vs"}]}, HUMAN)
            inventory.ingest_text(db, text(facts), SYSTEM, host_id="syn-vs")
            o = OSVSource(db, {}, Fetcher(offline=True), tmp)
            o.import_record(osv("DSA-V-1", ["CVE-2099-8201"], [aff("Debian:12", "nginx")], severity=REMOTE))
            o.import_record(osv("DSA-V-2", ["CVE-2099-8202"], [aff("Debian:12", "php8.2")], severity=REMOTE))
            o.mark_families_synced()
            runner.correlate(db, log=lambda m: None)
            return {r["vuln_id"]: loads(r["explanation"])["reachability"].get("version_shown")
                    for r in db.q("SELECT * FROM findings")}

    def test_banners(self):
        n = self.notes({"nginx.server_tokens": "on", "php.expose_php": "8.2=on"})
        self.assertIn("server_tokens on", n["CVE-2099-8201"])
        self.assertIn("expose_php = On", n["CVE-2099-8202"])
        n = self.notes({"nginx.server_tokens": "off", "php.expose_php": "8.2=off"})
        self.assertEqual(n, {"CVE-2099-8201": None, "CVE-2099-8202": None})
        n = self.notes({})                                       # an older collector: nothing said
        self.assertEqual(n, {"CVE-2099-8201": None, "CVE-2099-8202": None})


CONF = """
http { server_tokens off;
  server { listen 80; }
  server { listen 81; server_tokens on; }
  server { listen 82; location /x { server_tokens build; } }
  server { listen 83; server_tokens off; location /y { server_tokens off; } }
}
"""


class CollectorTest(unittest.TestCase):
    def test_server_tokens_per_block(self):
        with open(COL) as f:
            src = f.read()
        a = src.index('        NGTOK="$NGTOK $(')
        tok = src[a:src.index("tr '\\n' ' ')\"\n", a) + len("tr '\\n' ' ')\"\n")]
        b = src.index('        # on (every server block shows it)')
        case = src[b:src.index("        esac\n", b) + len("        esac\n")]
        shells = [s.split() for s in ("dash", "bash", "busybox sh") if shutil.which(s.split()[0])] or [["sh"]]
        for sh in shells:
            p = subprocess.run(sh + ["-c", 'meta() { echo "$2"; }\nbody=$(cat)\nNGTOK=""\n' + tok +
                                     'echo "$NGTOK"\n' + case], input=CONF, capture_output=True, text=True, timeout=30)
            with self.subTest(sh=sh[0]):
                self.assertEqual(p.stderr, "")
                self.assertEqual(p.stdout.split(), ["off", "on", "some", "off", "some"])
            for tok_, want in (("", "on"), (" off off ", "off"), (" on on ", "on"), (" off on ", "some")):
                q = subprocess.run(sh + ["-c", 'meta() { echo "$2"; }\nNGTOK="' + tok_ + '"\n' + case],
                                   capture_output=True, text=True, timeout=30)
                self.assertEqual(q.stdout.strip(), want)


if __name__ == "__main__":
    unittest.main()
