"""Dependency lock files under site roots: parsed on the server, counted only when installed, served like the site."""
import json
import unittest

from helpers import HUMAN, TempDir, aff, make_db, osv

from fleetvuln import config, inventory, lockfiles
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM, loads
from fleetvuln.feeds.base import Fetcher
from fleetvuln.feeds.osv import OSVSource

NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
COMPOSER = {"packages": [{"name": "guzzlehttp/guzzle", "version": "7.4.0"},
                         {"name": "symfony/http-kernel", "version": "v5.4.1"}],
            "packages-dev": [{"name": "phpunit/phpunit", "version": "5.6.2"}]}


def block(kind, path, data, installed, scope="site"):
    text = data if isinstance(data, str) else json.dumps(data, indent=4)
    out = [f"F\tbegin\t{kind}\t{path}\t{len(text)}\t{scope}"]
    if installed is not None:
        out.append("F\tinstalled\t" + " ".join(installed) + " ")
    return out + ["X\t" + ln for ln in text.splitlines()] + ["F\tend"]


def comps(kind, data, installed, path="/var/www/syn-shop/x"):
    path = path.rsplit("/", 1)[0] + "/" + kind
    rest, blocks = lockfiles.split(block(kind, path, data, installed))
    found, warns = lockfiles.components(blocks[0])
    return {(c["name"], c["version"], c["extra"]["dev"]) for c in found}, warns


class ParseTest(unittest.TestCase):
    def test_composer(self):
        got, warns = comps("composer.lock", COMPOSER, ["guzzlehttp/guzzle", "phpunit/phpunit"])
        # a dev package in vendor/ is on disk, and reachable like the rest; one not installed is not there
        self.assertEqual(got, {("guzzlehttp/guzzle", "7.4.0", False), ("phpunit/phpunit", "5.6.2", True)})
        self.assertEqual(warns, ["/var/www/syn-shop/composer.lock: 1 locked packages are not installed beside it "
                                 "(not counted)"])
        self.assertEqual(comps("composer.lock", COMPOSER, ["symfony/http-kernel"])[0], {("symfony/http-kernel", "5.4.1", False)})

    def test_nothing_installed(self):
        got, warns = comps("composer.lock", COMPOSER, None)
        self.assertEqual(got, set())
        self.assertIn("nothing installed beside it (vendor/ missing): 3", warns[0])

    def test_npm_v3_and_v1(self):
        v3 = {"lockfileVersion": 3, "packages": {"": {"name": "syn"}, "node_modules/lodash": {"version": "4.17.15"},
                                                 "node_modules/@syn/util": {"version": "1.0.0", "dev": True},
                                                 "node_modules/lodash/node_modules/minimist": {"version": "0.0.8"},
                                                 "packages/syn-ws": {"version": "1.0.0"},
                                                 "node_modules/syn-ws": {"link": True}}}
        got, _ = comps("package-lock.json", v3, ["lodash", "@syn/util"])
        self.assertEqual(got, {("lodash", "4.17.15", False), ("@syn/util", "1.0.0", True), ("minimist", "0.0.8", False)})
        v1 = {"lockfileVersion": 1, "dependencies": {"lodash": {"version": "4.17.15", "dependencies": {
            "minimist": {"version": "0.0.8"}}}, "express": {"version": "4.17.1"}}}
        got, warns = comps("npm-shrinkwrap.json", v1, ["lodash"])
        self.assertEqual(got, {("lodash", "4.17.15", False), ("minimist", "0.0.8", False)})
        self.assertIn("1 locked packages", warns[0])

    def test_yarn(self):
        v1 = ('# yarn lockfile v1\n\n"minimist@^1.2.0", minimist@^1.2.5:\n  version "1.2.5"\n\n'
              '"@syn/x@^2.0.0":\n  version "2.0.1"\n')
        self.assertEqual(comps("yarn.lock", v1, ["minimist", "@syn/x"])[0],
                         {("minimist", "1.2.5", False), ("@syn/x", "2.0.1", False)})
        berry = ('__metadata:\n  version: 6\n\n"lodash@npm:^4.17.0":\n  version: 4.17.15\n\n'
                 '"syn-app@workspace:.":\n  version: 0.0.0-use.local\n')
        self.assertEqual(comps("yarn.lock", berry, ["lodash", "syn-app"])[0], {("lodash", "4.17.15", False)})

    def test_cargo(self):
        lock = ('version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.100"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "abc"\n\n'
                '[[package]]\nname = "syn-app"\nversion = "0.1.0"\ndependencies = [\n "serde",\n]\n\n'
                '[[package]]\nname = "syn-git"\nversion = "0.2.0"\nsource = "git+https://git.example.internal/x#abc"\n\n'
                '[[package]]\nname = "smallvec"\nversion = "1.6.0"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n\n[metadata]\n')
        # built here (target/ beside it): every registry crate is linked into what was built; path and git crates
        # have no crates.io data
        self.assertEqual(comps("Cargo.lock", lock, ["*"])[0], {("serde", "1.0.100", False), ("smallvec", "1.6.0", False)})
        got, warns = comps("Cargo.lock", lock, None)
        self.assertEqual(got, set())
        self.assertIn("target/ missing", warns[0])

    def test_bad_input(self):
        got, warns = comps("composer.lock", "{not json", ["a/b"])
        self.assertEqual(got, set())
        self.assertIn("not readable", warns[0])
        # a block cut short is dropped, and its lines never reach the host's own records
        rest, blocks = lockfiles.split(["F\tbegin\tcomposer.lock\t/srv/x/composer.lock\t9", "X\t{", "M\thostname\tsyn"])
        self.assertEqual((rest, blocks), ([], []))
        self.assertEqual(comps("composer.lock", {"packages": [{"name": "../../x", "version": "1"},
                                                              {"name": "a/b", "version": "1;rm"}]}, ["a/b"])[0], set())


def text(pool="up", roots=None):
    lines = ["#fleetvuln-inventory 1"] + ([f"M\tfact.nginx.roots\t{roots}"] if roots is not None else []) + [ "M\thostname\tsyn-lk", "M\tmachine_id\tmid-syn-lk", "M\tos.id\tdebian",
             "M\tos.version_id\t12", "M\taddresses\t203.0.113.71", "M\texposure\t1",
             "S\ttcp\t0.0.0.0\t443\t/usr/sbin/nginx\tnginx\tnginx-core",
             "M\tfact.nginx.conf_files\t4", "M\tfact.nginx.upstreams\tfastcgi",
             "M\tfact.nginx.fastcgi\tunix:/run/php/php8.2-fpm.sock",
             f"M\tfact.php.fpm_pools\t8.2|/run/php/php8.2-fpm.sock|{pool}"]
    lines += block("composer.lock", "/var/www/syn-shop/composer.lock", COMPOSER, ["guzzlehttp/guzzle", "phpunit/phpunit"])
    lines += block("package-lock.json", "/srv/syn-node/package-lock.json",
                   {"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.15"}}}, ["lodash"])
    return "\n".join(lines) + "\n"


def dev_text():
    lines = ["#fleetvuln-inventory 1", "M\thostname\tsyn-ci", "M\tmachine_id\tmid-syn-ci", "M\tos.id\tdebian",
             "M\tos.version_id\t12", "M\taddresses\t203.0.113.72", "M\texposure\t1",
             "S\ttcp\t0.0.0.0\t443\t/usr/sbin/nginx\tnginx\tnginx-core"]
    lines += block("package-lock.json", "/home/syn-dev/syn-proj/package-lock.json",
                   {"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.15"},
                                                       "node_modules/syn-evil": {"version": "1.0.3"}}},
                   ["lodash", "syn-evil"], scope="dev")
    return "\n".join(lines) + "\n"


class CoverageTest(unittest.TestCase):
    def test_awaiting_ecosystem_feed(self):
        """Dependencies of an ecosystem whose OSV data never arrived are a coverage gap, not a clean result."""
        from fleetvuln.briefing import coverage
        with TempDir() as tmp:
            db = make_db(tmp)
            config.apply(db, {"hosts": [{"id": "syn-lk"}]}, HUMAN)
            inventory.ingest_text(db, text(), SYSTEM, host_id="syn-lk")
            o = OSVSource(db, {}, Fetcher(offline=True), tmp)
            self.assertIn("Packagist", o.auto_ecosystems())    # the next osv sync fetches it
            gap = {x["ecosystem"]: x for x in coverage(db)["awaiting_ecosystem_feed"]}
            self.assertEqual(set(gap), {"Packagist", "npm"})
            self.assertEqual((gap["Packagist"]["components"], gap["Packagist"]["hosts"]), (2, 1))
            self.assertIn("feeds sync osv", gap["npm"]["hint"])
            o.save_state("osv:Packagist", last_success="2026-12-07T00:00:00Z", status="ok")
            self.assertEqual([x["ecosystem"] for x in coverage(db)["awaiting_ecosystem_feed"]], ["npm"])


class DevTreeTest(unittest.TestCase):
    def test_dev_tree(self):
        with TempDir() as tmp:
            db = make_db(tmp)
            config.apply(db, {"hosts": [{"id": "syn-ci"}]}, HUMAN)
            inventory.ingest_text(db, dev_text(), SYSTEM, host_id="syn-ci")
            o = OSVSource(db, {}, Fetcher(offline=True), tmp)
            o.import_record(osv("GHSA-syn2", ["CVE-2099-7602"], [aff("npm", "lodash", fixed="4.17.21")], severity=NET))
            o.import_record(osv("MAL-2099-2", [], [aff("npm", "syn-evil", versions=["1.0.3"])],
                                summary="Malicious code in syn-evil (npm)"))
            o.mark_families_synced()
            runner.correlate(db, log=lambda m: None)
            f = {r["vuln_id"]: r for r in db.q("SELECT * FROM findings")}
            r = loads(f["CVE-2099-7602"]["explanation"])["reachability"]
            # a build host's dependency runs at build time, not on a request from the internet
            self.assertEqual(r["state"], "conditional")
            self.assertIn("developer or build tree (/home/syn-dev/syn-proj)", r["why"])
            self.assertNotEqual(f["CVE-2099-7602"]["priority"], "P1")
            self.assertEqual(f["MAL-2099-2"]["priority"], "P1")


class EndToEndTest(unittest.TestCase):
    def run_case(self, tmp, pool="up", roots=None):
        db = make_db(tmp)
        config.apply(db, {"hosts": [{"id": "syn-lk"}]}, HUMAN)
        inventory.ingest_text(db, text(pool, roots), SYSTEM, host_id="syn-lk")
        o = OSVSource(db, {}, Fetcher(offline=True), tmp)
        o.import_record(osv("GHSA-syn1", ["CVE-2099-7601"], [aff("Packagist", "phpunit/phpunit", fixed="5.6.3")], severity=NET))
        o.import_record(osv("GHSA-syn2", ["CVE-2099-7602"], [aff("npm", "lodash", fixed="4.17.21")], severity=NET))
        o.import_record(osv("GHSA-syn3", ["CVE-2099-7603"], [aff("Packagist", "guzzlehttp/guzzle", fixed="7.4.5")],
                            severity=NET))
        o.mark_families_synced()
        runner.correlate(db, log=lambda m: None)
        return {r["vuln_id"]: r for r in db.q("SELECT * FROM findings")}

    def reach(self, row):
        return loads(row["explanation"])["reachability"]

    def test_served_like_the_site(self):
        with TempDir() as tmp:
            f = self.run_case(tmp)
            self.assertEqual(set(f), {"CVE-2099-7601", "CVE-2099-7602", "CVE-2099-7603"})
            unit = f["CVE-2099-7601"]
            self.assertEqual(unit["verdict"], "affected")
            self.assertEqual(self.reach(unit)["state"], "reachable")
            self.assertIn("composer.lock) of the application at /var/www/syn-shop", self.reach(unit)["why"])
            self.assertEqual(unit["priority"], "P1")
            # how a Node application is served is not read yet: open, not closed
            self.assertEqual(self.reach(f["CVE-2099-7602"])["state"], "unverified")

    def test_orphan_application(self):
        """An application directory no nginx root serves does not inherit another site's PHP wiring (pilot)."""
        with TempDir() as tmp:
            f = self.run_case(tmp, roots="/var/www/syn-blog/public")
            r = self.reach(f["CVE-2099-7601"])
            self.assertEqual(r["state"], "unreachable")
            self.assertIn("nginx serves /var/www/syn-blog/public", r["why"])
            self.assertNotEqual(f["CVE-2099-7601"]["priority"], "P1")
        with TempDir() as tmp:   # the application's own public/ is served
            f = self.run_case(tmp, roots="/var/www/syn-shop/public")
            self.assertEqual(self.reach(f["CVE-2099-7601"])["state"], "reachable")

    def test_php_not_running(self):
        with TempDir() as tmp:
            f = self.run_case(tmp, pool="down")
            self.assertEqual(self.reach(f["CVE-2099-7603"])["state"], "unreachable")
            self.assertEqual(self.reach(f["CVE-2099-7602"])["state"], "unverified")


if __name__ == "__main__":
    unittest.main()
