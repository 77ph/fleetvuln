"""Package origin (#45) and snap transitional packages (#38): who built a package decides which data judges it."""
import json
import unittest

from helpers import AI, TempDir, aff, make_db, nvd_cve, osv

from fleetvuln import inventory
from fleetvuln.api.server import App, Request, h_explain
from fleetvuln.correlate import runner
from fleetvuln.correlate.engine import ORIGINS, package_origin
from fleetvuln.db import SYSTEM
from fleetvuln.feeds.base import Fetcher
from fleetvuln.feeds.nvd import NVDSource
from fleetvuln.feeds.osv import OSVSource

NOBLE = "\n".join([
    "#fleetvuln-inventory 1",
    "M\thostname\tsyn-noble", "M\tmachine_id\t00000000000000000000000000000001",
    "M\tos.id\tubuntu", "M\tos.version_id\t24.04", "M\tos.id_like\tdebian", "M\tos.codename\tnoble",
    "P\tdeb\tnodejs\t22.12.0-1nodesource1\tnodejs\tamd64\tExample Vendor Team <pkg@vendor.example.com>",
    "P\tdeb\tnodeold\t22.12.0-1\tnodeold\tamd64\tDistribution Developers <dev@distro.example.com>",
    "P\tdeb\tchromium-browser\t2:1snap1-0ubuntu2\tchromium-browser\tamd64\tDistribution Developers <dev@distro.example.com>",
    "P\tdeb\tlibpersonal\t1.0-1\tlibpersonal\tamd64\tA Developer <someone@personal.example.org>",
    "P\tdeb\tlibvend\t1.0-1\tlibvend\tamd64\tExample Vendor Team <pkg@vendor.example.com>",
    "P\tdeb\tlibplain\t1.0-1\tlibplain\tamd64",  # an older collector: no maintainer column
]) + "\n"

ROCKY = "\n".join([
    "#fleetvuln-inventory 1",
    "M\thostname\tsyn-rocky", "M\tmachine_id\t00000000000000000000000000000002",
    "M\tos.id\trocky", "M\tos.version_id\t9.4",
    "P\trpm\tnodejs\t22.12.0-1nodesource\tnodejs-22.12.0-1nodesource.src.rpm\tx86_64\t2\tExample Vendor",
    "P\trpm\tlibx\t1.0-1.el9\tlibx-1.0-1.el9.src.rpm\tx86_64\t(none)\tRocky Enterprise Software Foundation",
    "P\trpm\tliby\t1.0-1.el9\tliby-1.0-1.el9.src.rpm\tx86_64\t(none)\t(none)",
]) + "\n"


def comp(db, host, name):
    return db.one("SELECT * FROM components WHERE host_id=? AND name=?", (host, name))


class PackageOriginTest(unittest.TestCase):
    def setUp(self):  # a vendor address for the test; the shipped table names real vendors
        ORIGINS["deb"]["vendor_domains"]["vendor.example.com"] = "Example Vendor"
        self.addCleanup(ORIGINS["deb"]["vendor_domains"].pop, "vendor.example.com")

    def build(self, tmp):
        db = make_db(tmp)
        inventory.ingest_text(db, NOBLE, SYSTEM, host_id="syn-noble")
        inventory.ingest_text(db, ROCKY, SYSTEM, host_id="syn-rocky")
        o = OSVSource(db, {}, Fetcher(offline=True), tmp)
        # the distribution lists its own nodejs as affected with no fix; the vendor's build is another branch
        o.import_record(osv("UBUNTU-CVE-2099-6001", ["CVE-2099-6001"], [aff("Ubuntu:24.04:LTS", "nodejs"),
                                                                         aff("Ubuntu:24.04:LTS", "nodeold")]))
        o.import_record(osv("UBUNTU-CVE-2099-6002", ["CVE-2099-6002"], [aff("Ubuntu:24.04:LTS", "chromium-browser")]))
        o.import_record(osv("UBUNTU-CVE-2099-6003", ["CVE-2099-6003"], [aff("Ubuntu:24.04:LTS", "libpersonal"),
                                                                         aff("Ubuntu:24.04:LTS", "libplain")]))
        o.import_record(osv("RLSA-2099:6001", ["CVE-2099-6001"], [aff("Rocky Linux:9", "nodejs", "1:18.20.0-1.el9")]))
        o.import_record(osv("RLSA-2099:6004", ["CVE-2099-6004"], [aff("Rocky Linux:9", "libx"), aff("Rocky Linux:9", "liby")]))
        o.mark_families_synced()
        n = NVDSource(db, {}, Fetcher(offline=True), tmp)
        # upstream: CVE-2099-6001 is fixed in 22.5.0 (the vendor build 22.12.0 is not affected);
        # CVE-2099-6005 affects 22.x before 22.13.0 (the vendor build is)
        n.import_page(nvd_cve("CVE-2099-6001", "Flaw in Node.js.", 7.5, cpes=[
            {"criteria": "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", "versionStartIncluding": "18.0.0",
             "versionEndExcluding": "22.5.0"}]))
        n.import_page(nvd_cve("CVE-2099-6005", "Another flaw in Node.js.", 7.5, cpes=[
            {"criteria": "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", "versionStartIncluding": "22.0.0",
             "versionEndExcluding": "22.13.0"}]))
        n.save_state("nvd", last_success="2099-01-20T00:00:00Z", status="ok")
        runner.correlate(db, log=lambda m: None)
        return db

    def findings(self, db, host):
        return {(r["component_key"].split(":")[2], r["vuln_id"]): r
                for r in db.q("SELECT * FROM findings WHERE host_id=?", (host,))}

    def test_parse_and_classify(self):
        with TempDir() as tmp:
            db = make_db(tmp)
            inventory.ingest_text(db, NOBLE, SYSTEM, host_id="syn-noble")
            inventory.ingest_text(db, ROCKY, SYSTEM, host_id="syn-rocky")
            got = {(h, n): package_origin(comp(db, h, n), os_id) for h, os_id, n in (
                ("syn-noble", "ubuntu", "nodejs"), ("syn-noble", "ubuntu", "nodeold"),
                ("syn-noble", "ubuntu", "libpersonal"), ("syn-noble", "ubuntu", "libplain"),
                ("syn-noble", "ubuntu", "libvend"),
                ("syn-rocky", "rocky", "nodejs"), ("syn-rocky", "rocky", "libx"), ("syn-rocky", "rocky", "liby"))}
            self.assertEqual(got, {
                ("syn-noble", "nodejs"): "NodeSource",          # version marker
                ("syn-noble", "libvend"): "Example Vendor",     # vendor address
                ("syn-noble", "nodeold"): None,                 # the distribution's build
                ("syn-noble", "libpersonal"): None,             # a personal address is no evidence
                ("syn-noble", "libplain"): None,                # old collector: as before
                ("syn-rocky", "nodejs"): "Example Vendor",      # rpm Vendor not the distribution's
                ("syn-rocky", "libx"): None, ("syn-rocky", "liby"): None})

    def test_shipped_vendor_domains(self):
        """nginx.org's own packages name an F5 address as maintainer since F5 bought NGINX: both domains are
        vendors (matching an address against the table is tested above with vendor.example.com)."""
        doms = ORIGINS["deb"]["vendor_domains"]
        self.assertEqual((doms.get("f5.com"), doms.get("nginx.com")), ("NGINX (F5)", "NGINX"))

    def test_verdicts(self):
        with TempDir() as tmp:
            db = self.build(tmp)
            f = self.findings(db, "syn-noble")
            # the vendor nodejs is judged by upstream: fixed branch -> no finding; affected branch -> finding
            self.assertNotIn(("nodejs", "CVE-2099-6001"), f)
            self.assertEqual(f[("nodejs", "CVE-2099-6005")]["verdict"], "affected")
            e = json.loads(f[("nodejs", "CVE-2099-6005")]["explanation"])
            self.assertEqual(e["confidence"], "medium")
            self.assertIn("not from the distribution", " ".join(e["notes"]))
            self.assertIn("NodeSource", json.loads(f[("nodejs", "CVE-2099-6005")]["remediation"])["note"])
            # the distribution's own package keeps the distribution's verdict
            self.assertEqual(f[("nodeold", "CVE-2099-6001")]["verdict"], "affected")
            # a snap transitional package carries no code (#38)
            self.assertNotIn(("chromium-browser", "CVE-2099-6002"), f)
            app = App(db, tmp)
            ex = h_explain(app, Request("GET", "/", {"host": ["syn-noble"], "vuln": ["CVE-2099-6002"]}, {}, b"", {},
                                        AI))[1]
            self.assertEqual(ex["evaluations"][0]["explanation"]["verdict"], "not-affected")
            self.assertIn("transitional package", ex["evaluations"][0]["explanation"]["rule"])
            # unknown origin keeps the distribution's verdict
            self.assertEqual(f[("libpersonal", "CVE-2099-6003")]["verdict"], "affected")
            self.assertEqual(f[("libplain", "CVE-2099-6003")]["verdict"], "affected")
            r = self.findings(db, "syn-rocky")
            # Rocky's fixed-in 18.20.0 would read the vendor's 22.12.0 as fixed; upstream says not affected either
            self.assertNotIn(("nodejs", "CVE-2099-6001"), r)
            self.assertEqual(r[("nodejs", "CVE-2099-6005")]["verdict"], "affected")
            self.assertEqual(r[("libx", "CVE-2099-6004")]["verdict"], "affected")
            self.assertEqual(r[("liby", "CVE-2099-6004")]["verdict"], "affected")



class CoverageTest(unittest.TestCase):
    def test_third_party_packages_listed(self):
        from fleetvuln.briefing import coverage
        with TempDir() as tmp:
            t = PackageOriginTest()
            t.setUp()
            self.addCleanup(t.doCleanups)
            db = t.build(tmp)
            got = {(x["host"], x["package"]): (x["origin"], x["upstream_data"]) for x in coverage(db)["third_party_packages"]}
            self.assertEqual(got, {("syn-noble", "nodejs"): ("NodeSource", True),
                                   ("syn-noble", "libvend"): ("Example Vendor", False),
                                   ("syn-rocky", "nodejs"): ("Example Vendor", True)})


if __name__ == "__main__":
    unittest.main()


class VendorBackportTest(unittest.TestCase):
    """A repackager that patches older branches in place (deb.sury.org): the upstream version is below the
    fix, but the build may carry it. The match is possibly-affected with a changelog hint, never escalated."""

    INV = "\n".join([
        "#fleetvuln-inventory 1",
        "M\thostname\tsyn-sury", "M\tmachine_id\t00000000000000000000000000000003",
        "M\tos.id\tubuntu", "M\tos.version_id\t24.04", "M\tos.id_like\tdebian", "M\tos.codename\tnoble",
        "P\tdeb\tphp8.1-cli\t8.1.20-1+ubuntu24.04.1+deb.sury.org+1\tphp8.1\tamd64\tPHP Team <team@php.example.org>",
        "P\tdeb\tnodejs\t22.12.0-1nodesource1\tnodejs\tamd64\tExample Vendor Team <pkg@vendor.example.com>",
    ]) + "\n"

    def test_backporting_vendor_is_possibly_affected(self):
        from fleetvuln.feeds.extra import KEVSource
        with TempDir() as tmp:
            db = make_db(tmp)
            inventory.ingest_text(db, self.INV, SYSTEM, host_id="syn-sury")
            f = Fetcher(offline=True)
            n = NVDSource(db, {}, f, tmp)
            n.import_page(nvd_cve("CVE-2099-6101", "Flaw in PHP.", 9.8, cpes=[
                {"criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*", "versionStartIncluding": "8.1.0",
                 "versionEndExcluding": "8.1.30"}]))
            n.import_page(nvd_cve("CVE-2099-6102", "Flaw in Node.js.", 9.8, cpes=[
                {"criteria": "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", "versionStartIncluding": "22.0.0",
                 "versionEndExcluding": "22.13.0"}]))
            KEVSource(db, {}, f, tmp).import_data({"dateReleased": "2099-01-20", "vulnerabilities": [
                {"cveID": "CVE-2099-6101", "dateAdded": "2099-01-15"},
                {"cveID": "CVE-2099-6102", "dateAdded": "2099-01-15"}]})
            for name in ("nvd", "kev"):
                n.save_state(name, last_success="2099-01-20T00:00:00Z", status="ok")
            runner.correlate(db, log=lambda m: None)
            got = {r["component_key"].split(":")[2]: r for r in db.q("SELECT * FROM findings WHERE host_id='syn-sury'")}

            php = got["php8.1-cli"]
            self.assertEqual(php["verdict"], "possibly-affected")
            e = json.loads(php["explanation"])
            self.assertEqual(e["weak_evidence"], "vendor-backports")
            self.assertTrue(any("zgrep CVE-2099-6101" in x for x in e["notes"]), e["notes"])
            self.assertIn("deb.sury.org", json.loads(php["remediation"])["note"])
            # a vendor that ships upstream releases as they are is still judged by the version alone
            self.assertEqual(got["nodejs"]["verdict"], "affected")
            # 'known-exploited' escalates affected findings only: the backport case is checked, not escalated
            esc = {r["finding_id"] for r in db.q("SELECT finding_id FROM escalations WHERE rule='known-exploited'")}
            self.assertNotIn(php["id"], esc)
            self.assertIn(got["nodejs"]["id"], esc)

    def setUp(self):
        ORIGINS["deb"]["vendor_domains"]["vendor.example.com"] = "Example Vendor"
        self.addCleanup(ORIGINS["deb"]["vendor_domains"].pop, "vendor.example.com")
