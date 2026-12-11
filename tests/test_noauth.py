"""Services that answer without authentication (Redis, memcached, MongoDB, Elasticsearch, the Docker API): a finding
without a CVE, FV-EXPOSURE-*, from the collector's check of the running instance, reached like any listening service
and remediated by turning authentication on."""
import os
import shutil
import subprocess
import unittest

from helpers import HUMAN, TempDir, make_db

from fleetvuln import config, inventory, noauth
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM, loads

REDIS = "/usr/bin/redis-server"


def text(auth=(), listeners=()):
    lines = ["#fleetvuln-inventory 1", "M\thostname\tsyn-na", "M\tmachine_id\tmid-syn-na", "M\tos.id\tdebian",
             "M\tos.version_id\t12", "M\taddresses\t203.0.113.83", "M\texposure\t1"] + list(listeners) + list(auth)
    return "\n".join(lines) + "\n"


def run(db, auth=(), listeners=()):
    inventory.ingest_text(db, text(auth, listeners), SYSTEM, host_id="syn-na")
    runner.correlate(db, log=lambda m: None)
    return {r["vuln_id"]: r for r in db.q("SELECT * FROM findings")}


class ParseTest(unittest.TestCase):
    def test_records(self):
        m = inventory.parse_collector_output(text([
            f"A\tredis\toff\t{REDIS}\tno-password protected-mode-off",
            f"A\tredis\ton\t{REDIS}\trequirepass",               # a second instance of the same program
            "A\tmemcached\toff\t-\tno-sasl",
            "A\tsyn-unknown\toff\t-\t",                           # not in the catalog
            "A\tredis\tmaybe\t-\t"]))                             # not a state
        c = {(x["name"], x["path"]): x for x in m["components"] if x["class"] == "exposure"}
        self.assertEqual(sorted(c), [("memcached", ""), ("redis", REDIS)])
        self.assertEqual(c[("redis", REDIS)]["version"], "off")   # the worst of its instances
        self.assertEqual(c[("redis", REDIS)]["extra"]["why"], ["no-password", "protected-mode-off"])
        self.assertEqual(sum("authentication check" in w for w in m["warnings"]), 2)

    def test_catalog_ids(self):
        for name, s in noauth.services().items():
            self.assertTrue(s["id"].startswith("FV-EXPOSURE-"), name)
            self.assertTrue(s["vector"].startswith("CVSS:3.1/AV:N/"), name)


class CollectorTest(unittest.TestCase):
    """au_val, the collector's reader of 'key value', 'key: value' and 'key = value' lines, in every shell."""
    CONF = ("# requirepass commented-out\n"
            "port 6380\n"
            "requirepass   \"syn-secret\"   # trailing comment\n"
            "protected-mode no\n"
            "xpack.security.enabled: false\n"
            "protected-mode yes\n")      # the last active line wins

    def test_values(self):
        col = os.path.join(os.path.dirname(__file__), "..", "fleetvuln", "collectors", "collect.sh")
        with open(col) as f:
            src = f.read()
        fn = src[src.index("au_val() {"):src.index("au_redis() {")]
        shells = [s.split() for s in ("dash", "bash", "busybox sh") if shutil.which(s.split()[0])] or [["sh"]]
        with TempDir() as tmp:
            conf = os.path.join(tmp, "x.conf")
            with open(conf, "w") as f:
                f.write(self.CONF)
            script = fn + 'for k in port requirepass protected-mode "xpack\\.security\\.enabled" aclfile; do ' \
                          'printf "%s|" "$(au_val "$1" "$k")"; done\n'
            for sh in shells:
                r = subprocess.run(sh + ["-c", script, "sh", conf], capture_output=True, text=True, timeout=30)
                with self.subTest(sh=sh[0]):
                    self.assertEqual(r.stderr, "")
                    self.assertEqual(r.stdout, "6380|syn-secret|yes|false||")


class FindingTest(unittest.TestCase):
    def setUp(self):
        self.tmp = TempDir()
        self.db = make_db(self.tmp.__enter__())
        config.apply(self.db, {"hosts": [{"id": "syn-na"}]}, HUMAN)

    def tearDown(self):
        self.tmp.__exit__(None, None, None)

    def test_open_and_public(self):
        f = run(self.db, [f"A\tredis\toff\t{REDIS}\tno-password protected-mode-off"],
                [f"S\ttcp\t0.0.0.0\t6379\t{REDIS}\tredis-server\tredis-server"])
        r = f["FV-EXPOSURE-REDIS"]
        e = loads(r["explanation"])
        self.assertEqual((r["verdict"], r["priority"]), ("affected", "P1"))
        self.assertEqual(e["reachability"]["state"], "reachable")
        self.assertIn("protected mode is off", e["checks"][0]["evidence"])
        self.assertEqual(loads(r["remediation"])["action"], "configure")
        self.assertEqual(self.db.one("SELECT severity FROM vulns WHERE id='FV-EXPOSURE-REDIS'")[0], "critical")

    def test_loopback_only(self):
        f = run(self.db, [f"A\tredis\toff\t{REDIS}\tno-password protected-mode-off"],
                [f"S\ttcp\t127.0.0.1\t6379\t{REDIS}\tredis-server\tredis-server",
                 "S\ttcp\t0.0.0.0\t22\t/usr/sbin/sshd\tsshd\topenssh-server"])
        e = loads(f["FV-EXPOSURE-REDIS"]["explanation"])
        self.assertEqual(e["reachability"]["state"], "unreachable")
        self.assertIn("no public address", e["reachability"]["why"])
        self.assertNotEqual(f["FV-EXPOSURE-REDIS"]["priority"], "P1")

    def test_unknown_is_possible(self):
        f = run(self.db, ["A\tmemcached\tunknown\t-\tconfig-unreadable"],
                ["S\ttcp\t0.0.0.0\t11211\t-\t-\t-"])            # a collector without root: nothing attributed
        r = f["FV-EXPOSURE-MEMCACHED"]
        self.assertEqual(r["verdict"], "possibly-affected")
        self.assertEqual(loads(r["explanation"])["reachability"]["state"], "unverified")

    def test_turned_on_remediates(self):
        run(self.db, ["A\tmongodb\toff\t/usr/bin/mongod\tauthorization-not-enabled"],
            ["S\ttcp\t0.0.0.0\t27017\t/usr/bin/mongod\tmongod\tmongodb-org-server"])
        f = run(self.db, ["A\tmongodb\ton\t/usr/bin/mongod\tauthorization-enabled"],
                ["S\ttcp\t0.0.0.0\t27017\t/usr/bin/mongod\tmongod\tmongodb-org-server"])
        self.assertEqual(f["FV-EXPOSURE-MONGODB"]["verdict"], "not-affected")
        self.assertNotEqual(f["FV-EXPOSURE-MONGODB"]["state"], "new")

    def test_catalog_is_stored_once(self):
        run(self.db)
        seq = self.db.one("SELECT MAX(seq) FROM vulns")[0]
        self.assertEqual(noauth.sync_catalog(self.db), 0)          # unchanged: nothing rewritten
        self.assertEqual(self.db.one("SELECT MAX(seq) FROM vulns")[0], seq)


if __name__ == "__main__":
    unittest.main()
