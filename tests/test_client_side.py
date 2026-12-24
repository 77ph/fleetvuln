"""A flaw in a service's client, matched by version on the server's package (F2): not reached through the listener,
never an attack-path entry."""
import json
import unittest

from helpers import HUMAN, TempDir, aff, make_db, osv

from fleetvuln import attack_paths, config, inventory
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM
from fleetvuln.exposure import client_side, reach_state
from fleetvuln.feeds.base import Fetcher
from fleetvuln.feeds.osv import OSVSource

REMOTE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
LOCAL = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
SSHD = {"proto": "tcp", "address": "0.0.0.0", "port": 22, "exe": "/usr/sbin/sshd", "process": "sshd",
        "package": "openssh-server"}
CLIENT = ("ssh(1) in OpenSSH before 10.9 allows a malicious server to execute code on the client through a "
          "use-after-free during host key re-exchange")
SERVER = "sshd in OpenSSH before 10.9 has a race condition in its signal handler"


def comp(name):
    return {"name": name, "source_name": "openssh", "upstream": "openssh", "class": "package", "path": None}


def host():
    f = {"exposure": {"listeners": [SSHD], "addresses": ["203.0.113.42"]}}
    return {"id": "syn-ssh", "labels": json.dumps({"exposure": "internet"}), "facts": json.dumps(f)}


class ClientSideTest(unittest.TestCase):
    def test_patterns(self):
        names = {"openssh-server", "openssh"}
        self.assertTrue(client_side(names, CLIENT))
        self.assertTrue(client_side(names, "A use-after-free in the OpenSSH client when a malicious server re-keys"))
        self.assertTrue(client_side(names, "ssh-agent in OpenSSH loads an untrusted PKCS#11 library"))
        self.assertIsNone(client_side(names, SERVER))
        self.assertIsNone(client_side(names, "ssh(1) and sshd(8) in OpenSSH mishandle a channel"))
        self.assertIsNone(client_side(names, "The OpenSSH client and server mishandle a key type"))
        self.assertIsNone(client_side(names, "A flaw in OpenSSH before 10.9"))     # does not say: the server counts
        self.assertIsNone(client_side({"nginx"}, CLIENT))                        # only services in the table
        self.assertIsNone(client_side(names, None))

    def test_reach(self):
        st, why = reach_state(host(), comp("openssh-server"), {"cvss_vector": REMOTE, "summary": CLIENT})
        self.assertEqual(st, "unreachable")
        self.assertIn("OpenSSH client", why)
        self.assertIn("connects out", why)
        self.assertEqual(reach_state(host(), comp("openssh-server"), {"cvss_vector": REMOTE, "summary": SERVER})[0],
                         "reachable")
        # the client package keeps its own reason
        self.assertIn("client or tool package",
                      reach_state(host(), comp("openssh-client"), {"cvss_vector": REMOTE, "summary": CLIENT})[1])

    def test_no_entry(self):
        from datetime import datetime, timezone
        with TempDir() as tmp:
            db = make_db(tmp)
            config.apply(db, {"hosts": [{"id": "syn-ssh", "labels": {"exposure": "internet"}}]}, HUMAN)
            lines = ["#fleetvuln-inventory 1", "M\thostname\tsyn-ssh", "M\tmachine_id\tmid-syn-ssh",
                     "M\tos.id\tdebian", "M\tos.version_id\t12",
                     "P\tdeb\topenssh-server\t1:9.2p1-2\topenssh\tamd64",
                     "P\tdeb\topenssh-client\t1:9.2p1-2\topenssh\tamd64",
                     "P\tdeb\tsudo\t1.9.13p3-1\tsudo\tamd64"]
            inventory.ingest_text(db, "\n".join(lines) + "\n", SYSTEM, host_id="syn-ssh")
            o = OSVSource(db, {}, Fetcher(offline=True), tmp)
            o.import_record(osv("DSA-C-1", ["CVE-2099-8101"], [aff("Debian:12", "openssh")], severity=REMOTE,
                                summary=CLIENT))
            o.import_record(osv("DSA-C-2", ["CVE-2099-8102"], [aff("Debian:12", "sudo")], severity=LOCAL))
            o.mark_families_synced()
            runner.correlate(db, log=lambda m: None)
            now = datetime(2099, 1, 15, tzinfo=timezone.utc)
            self.assertEqual([p for p in attack_paths.find(db, now=now) if p.get("entries")], [])
            # the same flaw in sshd is a way in
            o.import_record(osv("DSA-C-3", ["CVE-2099-8103"], [aff("Debian:12", "openssh")], severity=REMOTE,
                                summary=SERVER))
            o.mark_families_synced()
            runner.correlate(db, log=lambda m: None)
            paths = attack_paths.find(db, now=now)
            self.assertEqual([e["vuln"] for p in paths for e in p.get("entries") or []], ["CVE-2099-8103"])


if __name__ == "__main__":
    unittest.main()
