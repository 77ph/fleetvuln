"""What a foothold gets without a CVE: the entry's user is root, or is in group docker, or may sudo without a
password; or it keeps credentials that reach beyond the host. Attack paths count the first as a way to root and list
the second."""
import unittest
from datetime import datetime, timezone

from helpers import HUMAN, TempDir, aff, make_db, osv

from fleetvuln import attack_paths, config, inventory
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM, loads
from fleetvuln.feeds.base import Fetcher
from fleetvuln.feeds.osv import OSVSource

REMOTE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
NOW = datetime(2099, 6, 1, tzinfo=timezone.utc)


def text(extra=()):
    lines = ["#fleetvuln-inventory 1", "M\thostname\tsyn-fh", "M\tmachine_id\tmid-syn-fh", "M\tos.id\tdebian",
             "M\tos.version_id\t12", "M\taddresses\t203.0.113.84", "M\texposure\t1",
             "P\tdeb\tnginx-core\t1.22.1-9\tnginx\tamd64",
             "S\ttcp\t0.0.0.0\t443\t/usr/sbin/nginx\tnginx\tnginx-core\twww-data"] + list(extra)
    return "\n".join(lines) + "\n"


class ParseTest(unittest.TestCase):
    def test_records(self):
        m = inventory.parse_collector_output(text(["U\twww-data\t33\tgroup-docker aws-credentials BAD!word",
                                                   "M\tfact.cloud\tamazon"]))
        self.assertEqual(m["exposure"]["listeners"][0]["user"], "www-data")
        self.assertEqual(m["exposure"]["users"]["www-data"], {"uid": 33, "what": ["group-docker", "aws-credentials"]})
        self.assertEqual(m["facts"]["cloud"], "amazon")

    def test_stored_and_replaced(self):
        with TempDir() as tmp:
            db = make_db(tmp)
            inventory.ingest_text(db, text(["U\twww-data\t33\tsudo-nopasswd", "M\tfact.cloud\tgoogle"]), SYSTEM,
                                  host_id="syn-fh")
            inventory.ingest_text(db, text(["U\twww-data\t33\t"]), SYSTEM, host_id="syn-fh")
            f = loads(db.one("SELECT facts FROM hosts WHERE id='syn-fh'")[0])
            self.assertEqual(f["exposure"]["users"]["www-data"]["what"], [])
            self.assertNotIn("cloud", f)       # no longer reported: not kept from the last inventory


class PathTest(unittest.TestCase):
    def paths(self, extra):
        with TempDir() as tmp:
            db = make_db(tmp)
            config.apply(db, {"hosts": [{"id": "syn-fh"}]}, HUMAN)
            inventory.ingest_text(db, text(extra), SYSTEM, host_id="syn-fh")
            o = OSVSource(db, {}, Fetcher(offline=True), tmp)
            o.import_record(osv("DSA-F-1", ["CVE-2099-8101"], [aff("Debian:12", "nginx")], severity=REMOTE,
                                published="2099-01-10T00:00:00Z"))
            o.mark_families_synced()
            runner.correlate(db, log=lambda m: None)
            return {p["host"]: p for p in attack_paths.find(db, now=NOW)}

    def test_no_foothold_facts(self):
        p = self.paths([])["syn-fh"]
        self.assertEqual((p["kind"], p["misconfig_escalations"], p["pivots"]), ("remote-entry", [], []))

    def test_docker_group_is_root(self):
        p = self.paths(["U\twww-data\t33\tgroup-docker kubeconfig"])["syn-fh"]
        self.assertEqual((p["kind"], p["priority"], p["confidence"]), ("remote-to-root", "P1", "high"))
        self.assertEqual(p["misconfig_escalations"][0]["what"], "group-docker")
        self.assertIn("www-data is in group docker", p["story"])
        self.assertEqual(p["pivots"][0]["what"], "kubeconfig")
        self.assertIn("beyond the host: a Kubernetes cluster's credentials", p["story"])

    def test_another_users_facts_do_not_count(self):
        p = self.paths(["U\tbackup\t34\tgroup-disk sudo-nopasswd"])["syn-fh"]
        self.assertEqual(p["kind"], "remote-entry")

    def test_cloud_vm(self):
        p = self.paths(["U\twww-data\t33\t", "M\tfact.cloud\tamazon"])["syn-fh"]
        self.assertEqual(p["pivots"][0]["what"], "cloud-amazon")
        self.assertIn("metadata service", p["story"])

    def test_readable_secrets_are_pivots(self):
        p = self.paths(["U\twww-data\t33\tapp-config-credentials unit-environment-secrets"])["syn-fh"]
        self.assertEqual(p["kind"], "remote-entry")          # credentials lead beyond the host, not to root
        self.assertEqual([x["what"] for x in p["pivots"]], ["app-config-credentials", "unit-environment-secrets"])
        self.assertIn("www-data can read (wp-config.php", p["pivots"][0]["how"])

    def test_exposure_is_an_entry(self):
        p = self.paths(["A\tredis\toff\t/usr/bin/redis-server\tno-password protected-mode-off",
                        "S\ttcp\t0.0.0.0\t6379\t/usr/bin/redis-server\tredis-server\tredis-server\tredis",
                        "U\tredis\t106\tsudo-nopasswd"])["syn-fh"]
        vulns = {e["vuln"]: e for e in p["entries"]}
        self.assertEqual(vulns["FV-EXPOSURE-REDIS"]["basis"], "open without authentication")
        self.assertEqual([m["user"] for m in p["misconfig_escalations"]], ["redis"])


class CollectorSecretsTest(unittest.TestCase):
    """fs_scan finds credential files by name or by a key named like a secret; fh_user counts those its user can read
    by the file's and its directory's modes. In every shell."""

    def test_readable_by_mode(self):
        from test_noauth import shell_run
        setup = ('mkdir -p "$1/a" "$1/b" "$1/c" "$1/d" "$1/e"; chmod 755 "$1/a" "$1/b" "$1/c" "$1/e"; chmod 700 "$1/d"\n'
                 'printf "<?php define(1);\\n" > "$1/a/wp-config.php"; chmod 644 "$1/a/wp-config.php"\n'
                 'printf "DB_PASSWORD=syn\\n" > "$1/b/.env"; chmod 600 "$1/b/.env"\n'
                 'printf "APP_NAME=syn\\n" > "$1/c/.env"; chmod 644 "$1/c/.env"\n'
                 'printf "x\\n" > "$1/d/wp-config.php"; chmod 644 "$1/d/wp-config.php"\n'
                 'mkdir -p "$1/e/proj"; printf "SECRET_KEY = 1\\n" > "$1/e/proj/settings.py"; chmod 640 "$1/e/proj/settings.py"\n')
        # the owner reads its own files; under root (CI containers) they get an owner of their own
        setup += 'O=$(id -u); if [ "$O" = 0 ]; then O=99998; chown 99998 "$1/b/.env" "$1/e/proj/settings.py"; fi\n'
        body = (setup +
                'SECRETS=$(fs_scan "$1/a" "$1/b" "$1/c" "$1/d" "$1/e"); fh_user 99999\n'
                'SECRETS=$(fs_scan "$1/b" "$1/c" "$1/d" "$1/e"); fh_user 99999\n'
                'fh_user "$O"\n')
        start = "FS_KEY="
        end = 'if [ "${FV_EXPOSURE:-1}" != 0 ]; then\n    meta exposure 1'
        for sh, (out, err) in shell_run(start, end, body, {}).items():
            with self.subTest(sh=sh):
                self.assertEqual(err, "")
                lines = [l.split("\t") for l in out.splitlines()]
                self.assertEqual(lines[0][3].split(), ["app-config-credentials"])   # a/wp-config.php
                self.assertEqual(lines[1][3].split(), [])     # b: not its file; c: no secret; d: closed directory
                self.assertIn("app-config-credentials", lines[2][3].split())          # the owner reads b and e


if __name__ == "__main__":
    unittest.main()
