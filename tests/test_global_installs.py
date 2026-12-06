"""Tools installed for the whole host or a user (npm -g, pipx, pip --user, cargo install) and the dependencies
they run with: matched like any ecosystem package, reached only through what runs them."""
import unittest

from helpers import HUMAN, TempDir, aff, make_db, osv

from fleetvuln import config, inventory
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM, loads
from fleetvuln.feeds.base import Fetcher
from fleetvuln.feeds.osv import OSVSource

NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
NM = "/usr/local/lib/node_modules"


def text(listeners=()):
    lines = ["#fleetvuln-inventory 1", "M\thostname\tsyn-gl", "M\tmachine_id\tmid-syn-gl", "M\tos.id\tdebian",
             "M\tos.version_id\t12", "M\taddresses\t203.0.113.81", "M\texposure\t1",
             "S\ttcp\t0.0.0.0\t443\t/usr/sbin/nginx\tnginx\tnginx-core"] + list(listeners)
    lines += [f"L\tnpm\tsyn-serve\t1.0.0\t{NM}/syn-serve\t\t\tnpm-global",
              f"L\tnpm\tms\t2.1.2\t{NM}/syn-serve/node_modules/ms\t\t\tnpm-global",
              f"L\tnpm\tms\t2.1.3\t{NM}/ms\t\t\tnpm-global",
              "L\tPyPI\trequests\t2.31.0\t/home/syn/.local/pipx/venvs/syn-cli\t\t\tpipx",
              "L\tcrates.io\tsyn-grep\t1.0.0\t/home/syn/.cargo\t\t\tcargo-install",
              "L\tPyPI\tsyn-odd\t1.0\t/x\t\t\tsomething-else"]
    return "\n".join(lines) + "\n"


class GlobalInstallTest(unittest.TestCase):
    def test_parse(self):
        m = inventory.parse_collector_output(text())
        c = {(x["name"], x["version"]): x for x in m["components"] if x["class"] == "ecosystem"}
        self.assertEqual(c[("ms", "2.1.2")]["extra"], {"install": "npm-global"})
        self.assertEqual(c[("syn-grep", "1.0.0")]["detection"], "global install (cargo-install)")
        self.assertNotIn("extra", c[("syn-odd", "1.0")])      # an unknown marker is not trusted
        # two versions of one package side by side are two components
        self.assertNotEqual(inventory.component_key(c[("ms", "2.1.2")]), inventory.component_key(c[("ms", "2.1.3")]))

    def run_case(self, listeners=()):
        with TempDir() as tmp:
            db = make_db(tmp)
            config.apply(db, {"hosts": [{"id": "syn-gl"}]}, HUMAN)
            inventory.ingest_text(db, text(listeners), SYSTEM, host_id="syn-gl")
            o = OSVSource(db, {}, Fetcher(offline=True), tmp)
            o.import_record(osv("GHSA-syn-g1", ["CVE-2099-7701"], [aff("npm", "ms", fixed="2.1.3")], severity=NET))
            o.import_record(osv("GHSA-syn-g2", ["CVE-2099-7702"], [aff("PyPI", "requests", fixed="2.32.0")], severity=NET))
            o.import_record(osv("RUSTSEC-2099-0001", ["CVE-2099-7703"], [aff("crates.io", "syn-grep", fixed="1.0.1")],
                                severity=NET))
            o.mark_families_synced()
            runner.correlate(db, log=lambda m: None)
            return {r["vuln_id"]: (r["verdict"], loads(r["explanation"])["reachability"])
                    for r in db.q("SELECT * FROM findings")}

    def test_matched_and_conditional(self):
        f = self.run_case()
        self.assertEqual({k: v[0] for k, v in f.items()},
                         {"CVE-2099-7701": "affected", "CVE-2099-7702": "affected", "CVE-2099-7703": "affected"})
        r = f["CVE-2099-7701"][1]
        self.assertEqual(r["state"], "conditional")        # nginx serves no node code
        self.assertIn("installed with npm -g (/usr/local/lib/node_modules)", r["why"])
        self.assertIn("pipx environment", f["CVE-2099-7702"][1]["why"])

    def test_runtime_or_install_listens(self):
        f = self.run_case(["S\ttcp\t0.0.0.0\t8080\t/usr/bin/node\tnode\tnodejs",
                           "S\ttcp\t0.0.0.0\t9000\t/home/syn/.cargo/bin/syn-grep\tsyn-grep\t-"])
        self.assertEqual(f["CVE-2099-7701"][1]["state"], "unverified")
        self.assertIn("runs node", f["CVE-2099-7701"][1]["why"])
        self.assertEqual(f["CVE-2099-7703"][1]["state"], "unverified")
        self.assertIn("runs from there", f["CVE-2099-7703"][1]["why"])
        self.assertEqual(f["CVE-2099-7702"][1]["state"], "conditional")   # no python listens


if __name__ == "__main__":
    unittest.main()
