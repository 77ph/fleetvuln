"""WordPress core, plugins and themes: collected from the site's files, matched through NVD records re-keyed by
slug (feeds/wordpress.py), reachable when nginx hands PHP requests to a running pool."""
import json
import unittest

from helpers import HUMAN, TempDir, make_db, nvd_cve

from fleetvuln import config, inventory
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM, loads
from fleetvuln.feeds import wordpress
from fleetvuln.feeds.base import Fetcher
from fleetvuln.feeds.nvd import NVDSource

SITE = "/srv/sites/syn-blog"


def text(fcgi="unix:/run/php/php8.3-fpm.sock", pool="up"):
    return "\n".join([
        "#fleetvuln-inventory 1", "M\thostname\tsyn-wp", "M\tmachine_id\tmid-syn-wp",
        "M\tos.id\tdebian", "M\tos.version_id\t12", "M\taddresses\t203.0.113.50",
        "P\tdeb\tnginx-core\t1.22.1-9\tnginx\tamd64", "M\texposure\t1",
        "S\ttcp\t0.0.0.0\t443\t/usr/sbin/nginx\tnginx\tnginx-core",
        "M\tfact.nginx.conf_files\t12", "M\tfact.nginx.upstreams\tfastcgi", f"M\tfact.nginx.fastcgi\t{fcgi}",
        f"M\tfact.php.fpm_pools\t8.3|/run/php/php8.3-fpm.sock|{pool}",
        f"L\tWordPress\twordpress\t6.4.3\t{SITE}\tWordPress",
        f"L\tWordPress:Plugin\tsyn-forms\t2.1.0\t{SITE}/wp-content/plugins/syn-forms\tSyn Forms",
        f"L\tWordPress:Plugin\tsyn-gallery\t3.0.0\t{SITE}/wp-content/plugins/syn-gallery\tSyn Gallery",
        f"L\tWordPress:Theme\tsyn-theme\t1.0\t{SITE}/wp-content/themes/syn-theme\tSyn Theme"]) + "\n"


def wp_cve(cid, desc, cpe, refs=(), cna=None, **rng):
    page = nvd_cve(cid, desc, 9.8, cpes=[dict(criteria=cpe, **rng)] if cpe else None, cna=cna)
    page["vulnerabilities"][0]["cve"]["references"] = [{"url": u} for u in refs]
    return page


class WordPressTest(unittest.TestCase):
    def test_parse(self):
        m = inventory.parse_inventory_text(text())
        wp = [c for c in m["components"] if (c.get("ecosystem") or "").startswith("WordPress")]
        self.assertEqual(len(wp), 4)
        forms = next(c for c in wp if c["name"] == "syn-forms")
        self.assertEqual((forms["ecosystem"], forms["version"], forms["extra"]["title"]),
                         ("WordPress:Plugin", "2.1.0", "Syn Forms"))

    def test_derive(self):
        rows = [{"kind": "upstream", "package": "synvendor:syn_forms", "ranges": [{"introduced": "0",
                 "last_affected": "2.1.0"}], "versions": [], "meta": {"target_sw": "wordpress"}}]
        out = wordpress.derive(rows, "The Syn Forms plugin for WordPress is vulnerable to SQL injection",
                               ["https://plugins.trac.wordpress.org/browser/syn-forms/trunk/a.php"])
        self.assertEqual([(r["ecosystem"], r["package"]) for r in out], [("WordPress:Plugin", "syn-forms")])
        # no slug in the references: NVD's product name, '_' read as '-'
        out = wordpress.derive(rows, "The Syn Forms plugin before 2.2 for WordPress allows XSS", [])
        self.assertEqual(out[0]["package"], "syn-forms")
        # Patchstack CNA: the slug is the packageName
        cna = [{"kind": "cna", "package": "syn-gallery-pro", "ranges": [{"introduced": "0", "fixed": "3.1.0"}],
                "versions": [], "meta": {"package_name": "syn-gallery",
                                         "collection_url": "https://wordpress.org/plugins"}}]
        self.assertEqual(wordpress.derive(cna, "Missing authorization in Syn Gallery", [])[0]["package"],
                         "syn-gallery")
        # core, and a plugin record whose configuration also names the WordPress platform
        core = [{"kind": "upstream", "package": "wordpress:wordpress", "ranges": [], "versions": [], "meta": {}}]
        self.assertEqual(wordpress.derive(core, "WordPress before 6.4.4 allows XSS", [])[0]["ecosystem"],
                         "WordPress")
        both = rows + [dict(core[0], meta={"conditional": True})]
        self.assertEqual({r["ecosystem"] for r in wordpress.derive(both, "The Syn Forms plugin for WordPress", [])},
                         {"WordPress:Plugin"})
        self.assertEqual(wordpress.derive([], "A flaw in nginx", []), [])

    def build(self, tmp, **kw):
        db = make_db(tmp)
        config.apply(db, {"hosts": [{"id": "syn-wp", "labels": {"exposure": "internet"}}]}, HUMAN)
        inventory.ingest_text(db, text(**kw), SYSTEM, host_id="syn-wp")
        n = NVDSource(db, {}, Fetcher(offline=True), tmp)
        n.import_page(wp_cve("CVE-2099-7401", "The Syn Forms plugin for WordPress is vulnerable to unauthenticated "
                             "SQL injection in versions up to, and including, 2.1.0",
                             "cpe:2.3:a:synvendor:syn_forms:*:*:*:*:*:wordpress:*:*",
                             ["https://plugins.trac.wordpress.org/browser/syn-forms/tags/2.1.0/x.php"],
                             versionEndIncluding="2.1.0"))
        n.import_page(wp_cve("CVE-2099-7402", "The Syn Gallery plugin for WordPress before 2.5.0 allows XSS",
                             "cpe:2.3:a:synvendor:syn_gallery:*:*:*:*:*:wordpress:*:*", versionEndExcluding="2.5.0"))
        n.import_page(wp_cve("CVE-2099-7403", "WordPress before 6.4.4 allows stored XSS",
                             "cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*", versionEndExcluding="6.4.4"))
        runner.correlate(db, log=lambda m: None)
        return db

    def test_matching_and_reach(self):
        with TempDir() as tmp:
            db = self.build(tmp)
            f = {r["vuln_id"]: r for r in db.q("SELECT * FROM findings WHERE host_id='syn-wp'")}
            self.assertEqual(f["CVE-2099-7401"]["verdict"], "affected")          # 2.1.0 <= 2.1.0
            self.assertEqual(f["CVE-2099-7403"]["verdict"], "affected")          # core 6.4.3 < 6.4.4
            self.assertNotIn("CVE-2099-7402", {k for k, r in f.items() if r["verdict"] == "affected"})  # 3.0.0
            ex = loads(f["CVE-2099-7401"]["explanation"])
            self.assertEqual(ex["reachability"]["state"], "reachable")
            self.assertIn("WordPress plugin", ex["reachability"]["why"])
            self.assertEqual(f["CVE-2099-7401"]["priority"], "P1")                # critical, reachable

    def test_php_not_running(self):
        with TempDir() as tmp:
            db = self.build(tmp, pool="down")
            f = db.one("SELECT * FROM findings WHERE vuln_id='CVE-2099-7401'")
            self.assertEqual(loads(f["explanation"])["reachability"]["state"], "unreachable")
            self.assertNotEqual(f["priority"], "P1")

    def test_backfill(self):
        """Records stored before WordPress rows existed get them once."""
        with TempDir() as tmp:
            db = make_db(tmp)
            n = NVDSource(db, {}, Fetcher(offline=True), tmp)
            n.import_page(wp_cve("CVE-2099-7404", "The Syn Forms plugin for WordPress is vulnerable",
                                 "cpe:2.3:a:synvendor:syn_forms:*:*:*:*:*:wordpress:*:*",
                                 versionEndIncluding="2.1.0"))
            with db.tx() as c:
                c.execute("DELETE FROM affected WHERE ecosystem LIKE 'WordPress%'")
                c.execute("DELETE FROM meta WHERE key=?", (wordpress.BACKFILL_KEY,))
            self.assertEqual(wordpress.backfill(db, log=lambda m: None), 1)
            self.assertEqual(wordpress.backfill(db, log=lambda m: None), 0)  # once
            r = db.one("SELECT ecosystem, package FROM affected WHERE ecosystem LIKE 'WordPress%'")
            self.assertEqual(tuple(r), ("WordPress:Plugin", "syn-forms"))


if __name__ == "__main__":
    unittest.main()
