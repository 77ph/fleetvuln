"""A program rebuilt in place supersedes the rest of its install, not the libraries other programs load."""
import json
import unittest

from helpers import TempDir, aff, make_db, osv

from fleetvuln import inventory
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM
from fleetvuln.feeds.base import Fetcher
from fleetvuln.feeds.osv import OSVSource

PKGS = [("nginx-core", "1.14.0-0ubuntu1.11", "nginx"), ("nginx", "1.14.0-0ubuntu1.11", "nginx"),
        ("nginx-common", "1.14.0-0ubuntu1.11", "nginx"), ("libnginx-mod-http-geoip", "1.14.0-0ubuntu1.11", "nginx"),
        ("openssl", "1.1.1-1ubuntu2.1~18.04.23", "openssl"), ("libssl1.1", "1.1.1-1ubuntu2.1~18.04.23", "openssl")]


def text(rebuilt):
    lines = ["#fleetvuln-inventory 1", "M\thostname\tsyn-sup", "M\tmachine_id\tmid-syn-sup",
             "M\tos.id\tubuntu", "M\tos.version_id\t18.04", "M\tos.codename\tbionic"]
    lines += [f"P\tdeb\t{n}\t{v}\t{s}\tamd64" for n, v, s in PKGS]
    if rebuilt:
        lines += ["B\tnginx\t/usr/sbin/nginx\tnginx-core\tnginx version: nginx/1.30.7",
                  "B\topenssl\t/usr/bin/openssl\topenssl\tOpenSSL 3.4.0 22 Oct 2024"]
    return "\n".join(lines) + "\n"


class SupersededSiblingsTest(unittest.TestCase):
    def test_siblings(self):
        with TempDir() as tmp:
            db = make_db(tmp)
            inventory.ingest_text(db, text(False), SYSTEM, host_id="syn-sup")
            o = OSVSource(db, {}, Fetcher(offline=True), tmp)
            o.import_record(osv("UBUNTU-CVE-2099-9301", ["CVE-2099-9301"], [aff("Ubuntu:18.04:LTS", "nginx")]))
            o.import_record(osv("UBUNTU-CVE-2099-9302", ["CVE-2099-9302"], [aff("Ubuntu:18.04:LTS", "openssl")]))
            o.mark_families_synced()
            runner.correlate(db, log=lambda m: None)

            def open_on():
                return sorted(r["component_key"].split(":")[2] for r in db.q(
                    "SELECT component_key FROM findings WHERE state NOT IN ('closed','remediated')"))
            self.assertEqual(open_on(), ["libnginx-mod-http-geoip", "libssl1.1", "nginx", "nginx-common", "nginx-core",
                                         "openssl"])

            # nginx and openssl rebuilt in place: the nginx install goes with its binary; libssl1.1 stays, since
            # every TLS service still loads it
            inventory.ingest_text(db, text(True), SYSTEM, host_id="syn-sup")
            sup = {r["name"]: json.loads(r["extra"] or "{}").get("superseded_by_binary")
                   for r in db.q("SELECT name, extra FROM components WHERE host_id='syn-sup' AND class='package'")}
            self.assertEqual({n for n, v in sup.items() if v},
                             {"nginx-core", "nginx", "nginx-common", "libnginx-mod-http-geoip", "openssl"})
            self.assertEqual(sup["nginx-common"]["via"], "nginx-core")
            runner.correlate(db, log=lambda m: None)
            self.assertEqual(open_on(), ["libssl1.1"])
            r = db.one("SELECT * FROM findings WHERE component_key LIKE 'package:deb:nginx-common%'")
            self.assertIn("package superseded", r["state_reason"])
            self.assertIn("/usr/sbin/nginx reports 1.30.7", r["state_reason"])

            # a different source version is another install: not superseded
            c = {"name": "nginx-common", "source_name": "nginx", "source_version": "1.18.0-0ubuntu1", "version": "x"}
            owner = {"name": "nginx-core", "source_name": "nginx", "source_version": "1.14.0-0ubuntu1.11"}
            inventory._supersede_siblings(owner, ["nginx-*"], [owner, c], "/usr/sbin/nginx", "1.30.7")
            self.assertNotIn("extra", c)


if __name__ == "__main__":
    unittest.main()
