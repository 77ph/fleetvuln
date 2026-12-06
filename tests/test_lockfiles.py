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


def block(kind, path, data, installed):
    text = data if isinstance(data, str) else json.dumps(data, indent=4)
    out = [f"F\tbegin\t{kind}\t{path}\t{len(text)}"]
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

    def test_bad_input(self):
        got, warns = comps("composer.lock", "{not json", ["a/b"])
        self.assertEqual(got, set())
        self.assertIn("not readable", warns[0])
        # a block cut short is dropped, and its lines never reach the host's own records
        rest, blocks = lockfiles.split(["F\tbegin\tcomposer.lock\t/srv/x/composer.lock\t9", "X\t{", "M\thostname\tsyn"])
        self.assertEqual((rest, blocks), ([], []))
        self.assertEqual(comps("composer.lock", {"packages": [{"name": "../../x", "version": "1"},
                                                              {"name": "a/b", "version": "1;rm"}]}, ["a/b"])[0], set())


def text(pool="up"):
    lines = ["#fleetvuln-inventory 1", "M\thostname\tsyn-lk", "M\tmachine_id\tmid-syn-lk", "M\tos.id\tdebian",
             "M\tos.version_id\t12", "M\taddresses\t203.0.113.71", "M\texposure\t1",
             "S\ttcp\t0.0.0.0\t443\t/usr/sbin/nginx\tnginx\tnginx-core",
             "M\tfact.nginx.conf_files\t4", "M\tfact.nginx.upstreams\tfastcgi",
             "M\tfact.nginx.fastcgi\tunix:/run/php/php8.2-fpm.sock",
             f"M\tfact.php.fpm_pools\t8.2|/run/php/php8.2-fpm.sock|{pool}"]
    lines += block("composer.lock", "/var/www/syn-shop/composer.lock", COMPOSER, ["guzzlehttp/guzzle", "phpunit/phpunit"])
    lines += block("package-lock.json", "/srv/syn-node/package-lock.json",
                   {"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.15"}}}, ["lodash"])
    return "\n".join(lines) + "\n"


class EndToEndTest(unittest.TestCase):
    def run_case(self, tmp, pool="up"):
        db = make_db(tmp)
        config.apply(db, {"hosts": [{"id": "syn-lk"}]}, HUMAN)
        inventory.ingest_text(db, text(pool), SYSTEM, host_id="syn-lk")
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

    def test_php_not_running(self):
        with TempDir() as tmp:
            f = self.run_case(tmp, pool="down")
            self.assertEqual(self.reach(f["CVE-2099-7603"])["state"], "unreachable")
            self.assertEqual(self.reach(f["CVE-2099-7602"])["state"], "unverified")


if __name__ == "__main__":
    unittest.main()
