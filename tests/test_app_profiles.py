"""Application profiles (data/apps, docs/app-profiles.md): web applications and their extensions are found by
declarative profiles, matched through NVD records re-keyed by the profiles' rules, and reachable when the web
server hands requests to their runtime."""
import unittest

from helpers import HUMAN, TempDir, make_db, nvd_cve

from fleetvuln import apps, config, inventory
from fleetvuln.collect import collector_script
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM, loads
from fleetvuln.feeds.base import Fetcher
from fleetvuln.feeds.nvd import NVDSource

SITE = "/srv/sites/syn-blog"


def text(pool="up", roots=None):
    return "\n".join(["#fleetvuln-inventory 1"] + ([f"M\tfact.nginx.roots\t{roots}"] if roots is not None else []) + [ "M\thostname\tsyn-app", "M\tmachine_id\tmid-syn-app",
        "M\tos.id\tdebian", "M\tos.version_id\t12", "M\taddresses\t203.0.113.51",
        "P\tdeb\tnginx-core\t1.22.1-9\tnginx\tamd64", "M\texposure\t1",
        "S\ttcp\t0.0.0.0\t443\t/usr/sbin/nginx\tnginx\tnginx-core",
        "M\tfact.nginx.conf_files\t12", "M\tfact.nginx.upstreams\tfastcgi",
        "M\tfact.nginx.fastcgi\tunix:/run/php/php8.3-fpm.sock", f"M\tfact.php.fpm_pools\t8.3|/run/php/php8.3-fpm.sock|{pool}",
        f"C\twordpress\t6.4.3\t{SITE}\twordpress:wordpress\tapp profile wordpress\tapplication",
        f"L\tWordPress:Plugin\tsyn-forms\t2.1.0\t{SITE}/wp-content/plugins/syn-forms\tSyn Forms\twordpress",
        f"L\tWordPress:Plugin\tsyn-gallery\t3.0.0\t{SITE}/wp-content/plugins/syn-gallery\tSyn Gallery\twordpress"]) + "\n"


def page(cid, desc, cpe=None, refs=(), cna=None, **rng):
    p = nvd_cve(cid, desc, 9.8, cpes=[dict(criteria=cpe, **rng)] if cpe else None, cna=cna)
    p["vulnerabilities"][0]["cve"]["references"] = [{"url": u} for u in refs]
    return p


class ProfileFormatTest(unittest.TestCase):
    def test_catalog_loads(self):
        p = apps.profiles()
        self.assertTrue({"wordpress", "drupal", "joomla", "nextcloud", "mediawiki"} <= set(p))
        self.assertEqual(p["wordpress"]["runtime"], "php")
        self.assertEqual(p["wordpress"]["ext"][0]["ecosystem"], "WordPress:Plugin")

    def test_rejects_what_the_collector_could_misread(self):
        base = "app\tx\nmarker\ta.php\nversion\tline\tv.txt\tv\ncomponent\tcpe\tx:x\n"
        apps.parse(base)
        for bad in ("marker\t../etc/passwd", "marker\t/etc/passwd", "version\tshell\tv.txt\tv",
                    "version\tline\tv.txt\tv/e", "ext\tE\tp/*\theader\t*.php\tVer;sion", "title\tit's",
                    "frobnicate\tx", "ref-slug\tE\t(unclosed"):
            with self.assertRaises(apps.ProfileError, msg=bad):
                apps.parse(base + bad + "\n")
        with self.assertRaises(apps.ProfileError):
            apps.parse("app\tx\nmarker\ta.php\n")  # no version or component

    def test_collector_gets_the_catalog(self):
        s = collector_script()
        self.assertTrue(s.startswith("#!/bin/sh\nFV_APPS='"))
        self.assertEqual(s.count("'", 0, s.index("\n", s.index("FV_APPS"))), 1)  # quoted once, no quote inside
        self.assertNotIn("FV_APPS='", collector_script(with_apps=False))


class RekeyTest(unittest.TestCase):
    PLUGIN = [{"kind": "upstream", "package": "synvendor:syn_forms", "ranges": [{"introduced": "0",
               "last_affected": "2.1.0"}], "versions": [], "meta": {"target_sw": "wordpress"}}]

    def test_slug_sources(self):
        out = apps.rekey(self.PLUGIN, "The Syn Forms plugin for WordPress is vulnerable to SQL injection",
                         ["https://plugins.trac.wordpress.org/browser/syn-forms/trunk/a.php"])
        self.assertEqual([(r["ecosystem"], r["package"]) for r in out], [("WordPress:Plugin", "syn-forms")])
        out = apps.rekey(self.PLUGIN, "The Syn Forms plugin before 2.2 for WordPress allows XSS", [])
        self.assertEqual(out[0]["package"], "syn-forms")          # CPE product, '_' read as '-'
        cna = [{"kind": "cna", "package": "syn gallery", "ranges": [{"introduced": "0", "fixed": "3.1.0"}],
                "versions": [], "meta": {"package_name": "syn-gallery",
                                         "collection_url": "https://wordpress.org/plugins"}}]
        self.assertEqual(apps.rekey(cna, "Missing authorization in Syn Gallery", [])[0]["package"], "syn-gallery")
        theme = apps.rekey(self.PLUGIN, "The Syn theme for WordPress allows XSS", [])
        self.assertEqual(theme[0]["ecosystem"], "WordPress:Theme")

    def test_not_an_extension(self):
        core = [{"kind": "upstream", "package": "wordpress:wordpress", "ranges": [], "versions": [], "meta": {}}]
        self.assertEqual(apps.rekey(core, "WordPress before 6.4.4 allows XSS", []), [])  # core: matched by CPE
        self.assertEqual(apps.rekey([], "A flaw in nginx", []), [])


class EndToEndTest(unittest.TestCase):
    def build(self, tmp, **kw):
        db = make_db(tmp)
        config.apply(db, {"hosts": [{"id": "syn-app", "labels": {"exposure": "internet"}}]}, HUMAN)
        inventory.ingest_text(db, text(**kw), SYSTEM, host_id="syn-app")
        n = NVDSource(db, {}, Fetcher(offline=True), tmp)
        n.import_page(page("CVE-2099-7401", "The Syn Forms plugin for WordPress is vulnerable to unauthenticated SQL "
                           "injection in versions up to, and including, 2.1.0",
                           "cpe:2.3:a:synvendor:syn_forms:*:*:*:*:*:wordpress:*:*",
                           ["https://plugins.trac.wordpress.org/browser/syn-forms/tags/2.1.0/x.php"],
                           versionEndIncluding="2.1.0"))
        n.import_page(page("CVE-2099-7402", "The Syn Gallery plugin for WordPress before 2.5.0 allows XSS",
                           "cpe:2.3:a:synvendor:syn_gallery:*:*:*:*:*:wordpress:*:*", versionEndExcluding="2.5.0"))
        n.import_page(page("CVE-2099-7403", "WordPress before 6.4.4 allows stored XSS",
                           "cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*", versionEndExcluding="6.4.4"))
        runner.correlate(db, log=lambda m: None)
        return db

    def test_matching_and_reach(self):
        with TempDir() as tmp:
            db = self.build(tmp)
            f = {r["vuln_id"]: r for r in db.q("SELECT * FROM findings WHERE host_id='syn-app'")}
            self.assertEqual(f["CVE-2099-7401"]["verdict"], "affected")       # plugin 2.1.0 <= 2.1.0
            self.assertEqual(f["CVE-2099-7403"]["verdict"], "affected")       # core 6.4.3 < 6.4.4 (CPE)
            self.assertNotIn("CVE-2099-7402", {k for k, r in f.items() if r["verdict"] == "affected"})
            core = loads(f["CVE-2099-7403"]["remediation"])
            self.assertEqual((core["action"], core["to"]), ("upgrade-application", "6.4.4"))
            ex = loads(f["CVE-2099-7401"]["explanation"])
            self.assertEqual(ex["reachability"]["state"], "reachable")
            self.assertIn("extension of WordPress", ex["reachability"]["why"])
            self.assertEqual(f["CVE-2099-7401"]["priority"], "P1")

    def test_site_not_served(self):
        """A site no nginx document root contains cannot be requested, whatever PHP wiring the host has."""
        def plugin(roots):
            with TempDir() as tmp:
                db = self.build(tmp, roots=roots)
                f = db.one("SELECT * FROM findings WHERE vuln_id='CVE-2099-7401'")
                return loads(f["explanation"])["reachability"], f["priority"]
        r, prio = plugin("/var/www/syn-other /srv/syn-static")
        self.assertEqual(r["state"], "unreachable")
        self.assertIn("no document root nginx serves contains it", r["why"])
        self.assertNotEqual(prio, "P1")
        self.assertEqual(plugin(SITE)[0]["state"], "reachable")
        self.assertEqual(plugin("/srv/sites")[0]["state"], "reachable")         # served under a path
        self.assertEqual(plugin("/var/www/syn-other variable")[0]["state"], "reachable")   # root set at run time

    def test_php_not_running(self):
        with TempDir() as tmp:
            db = self.build(tmp, pool="down")
            f = db.one("SELECT * FROM findings WHERE vuln_id='CVE-2099-7401'")
            self.assertEqual(loads(f["explanation"])["reachability"]["state"], "unreachable")
            self.assertNotEqual(f["priority"], "P1")

    def test_backfill(self):
        with TempDir() as tmp:
            db = make_db(tmp)
            n = NVDSource(db, {}, Fetcher(offline=True), tmp)
            n.import_page(page("CVE-2099-7404", "The Syn Forms plugin for WordPress is vulnerable",
                               "cpe:2.3:a:synvendor:syn_forms:*:*:*:*:*:wordpress:*:*", versionEndIncluding="2.1.0"))
            with db.tx() as c:
                c.execute("DELETE FROM affected WHERE kind='ecosystem'")
                c.execute("DELETE FROM meta WHERE key=?", (apps.REKEY_BACKFILL_KEY,))
            self.assertEqual(apps.rekey_backfill(db, log=lambda m: None), 1)
            self.assertEqual(apps.rekey_backfill(db, log=lambda m: None), 0)   # once per catalog
            r = db.one("SELECT ecosystem, package FROM affected WHERE kind='ecosystem'")
            self.assertEqual(tuple(r), ("WordPress:Plugin", "syn-forms"))


class EditionAndBoundTest(unittest.TestCase):
    """Pilot false positives: a paid edition's fix put on the free slug, and an old CPE with no version bound."""
    def build(self, tmp):
        db = make_db(tmp)
        config.apply(db, {"hosts": [{"id": "syn-app", "labels": {"exposure": "internet"}}]}, HUMAN)
        inventory.ingest_text(db, text(), SYSTEM, host_id="syn-app")   # syn-forms 2.1.0, syn-gallery 3.0.0
        n = NVDSource(db, {}, Fetcher(offline=True), tmp)
        gallery = "cpe:2.3:a:synvendor:syn_gallery:*:*:*:*:{}:wordpress:*:*"
        # free edition fixed in 2.5 (3.0.0 is patched); the Pro line, numbered apart, fixed in 4.5.14
        n.import_page(nvd_cve("CVE-2099-7411", "The Syn Gallery plugin for WordPress allows XSS", 9.8, cpes=[
            {"criteria": gallery.format("-"), "versionEndExcluding": "2.5"},
            {"criteria": gallery.format("pro"), "versionEndExcluding": "4.5.14"}]))
        # a CNA record: the free plugin by packageName, the Pro product without one; references name the free slug
        p = nvd_cve("CVE-2099-7412", "Syn Gallery and Syn Gallery Pro allow CSRF", 9.8, cna=[
            {"vendor": "synvendor", "product": "Syn Gallery", "packageName": "syn-gallery",
             "collectionURL": "https://wordpress.org/plugins", "versions": [
                 {"version": "0", "lessThan": "2.0", "status": "affected"}]},
            {"vendor": "synvendor", "product": "Syn Gallery Pro", "versions": [
                {"version": "0", "lessThan": "4.9.8", "status": "affected"}]}])
        p["vulnerabilities"][0]["cve"]["references"] = [
            {"url": "https://plugins.trac.wordpress.org/browser/syn-gallery/trunk/x.php"}]
        n.import_page(p)
        # an old record whose CPE has no version, but whose text does
        n.import_page(nvd_cve("CVE-2099-7413", "Unspecified vulnerability in Syn Forms before 1.0.2, a WordPress "
                              "plugin", 10.0, published="2007-05-15T00:00:00.000",
                              cpes=[{"criteria": "cpe:2.3:a:synvendor:syn_forms:*:*:*:*:*:*:*:*"}]))
        # an old record with no bound anywhere: weak evidence, capped by policy (unbounded_match_cap)
        n.import_page(nvd_cve("CVE-2099-7414", "Unspecified vulnerability in the Syn Forms WordPress plugin", 10.0,
                              published="2009-05-15T00:00:00.000",
                              cpes=[{"criteria": "cpe:2.3:a:synvendor:syn_forms:*:*:*:*:*:*:*:*"}]))
        runner.correlate(db, log=lambda m: None)
        return db

    def test_editions_and_bounds(self):
        with TempDir() as tmp:
            db = self.build(tmp)
            f = {r["vuln_id"]: r for r in db.q("SELECT * FROM findings WHERE host_id='syn-app'")}
            affected = {k for k, r in f.items() if r["verdict"] in ("affected", "possibly-affected")}
            self.assertNotIn("CVE-2099-7411", affected)
            self.assertNotIn("CVE-2099-7412", affected)
            self.assertNotIn("CVE-2099-7413", affected)
            # the Pro edition's range lives under its own directory name
            pro = db.q("SELECT package FROM affected WHERE kind='ecosystem' AND advisory_id='nvd:CVE-2099-7411'")
            self.assertEqual(sorted(r["package"] for r in pro), ["syn-gallery", "syn-gallery-pro"])
            u = f["CVE-2099-7414"]
            self.assertEqual(u["verdict"], "possibly-affected")
            self.assertEqual(loads(u["explanation"])["weak_evidence"], "unbounded")
            self.assertEqual(u["effective_severity"], "low")
            self.assertNotEqual(u["priority"], "P1")

    def test_description_bound(self):
        b = apps._description_bound
        self.assertEqual(b("Syn Forms before 2.0.2, a WordPress plugin"), {"introduced": "0", "fixed": "2.0.2"})
        self.assertEqual(b("Syn Forms 2.0.1 and earlier allows XSS"), {"introduced": "0", "last_affected": "2.0.1"})
        self.assertEqual(b("in versions up to, and including, 2.1.0"), {"introduced": "0", "last_affected": "2.1.0"})
        self.assertEqual(b("Syn Forms through 3.4 for WordPress"), {"introduced": "0", "last_affected": "3.4"})
        self.assertIsNone(b("Syn Forms before 2.0.2 and Syn Pro before 4.1.0"))   # two lines: no single bound
        self.assertIsNone(b("A flaw in Syn Forms"))


if __name__ == "__main__":
    unittest.main()
