"""Exposure facts from the collector: listeners, replaced binaries, autoloadable kernel modules, nginx features."""
import json
import unittest

from helpers import TempDir, make_db

from fleetvuln import exposure, inventory
from fleetvuln.briefing import coverage
from fleetvuln.db import SYSTEM


def text(listeners=(), exposure_ran=True, facts=(), addresses="203.0.113.10 fd00::5"):
    lines = ["#fleetvuln-inventory 1", "M\thostname\tsyn-exp", "M\tmachine_id\tmid-syn-exp",
             "M\tos.id\tdebian", "M\tos.version_id\t12", f"M\taddresses\t{addresses}",
             "M\tcollector.version\t1",
             "P\tdeb\tnginx-core\t1.22.1-9\tnginx\tamd64"]
    if exposure_ran:
        lines.append("M\texposure\t1")
    lines += ["S\t" + "\t".join(x) for x in listeners]
    lines += [f"M\tfact.{k}\t{v}" for k, v in facts]
    return "\n".join(lines) + "\n"


WEB = [("tcp", "0.0.0.0", "443", "/usr/sbin/nginx", "nginx", "nginx-core"),
       ("udp", "::", "443", "/usr/sbin/nginx", "nginx", "nginx-core"),
       ("tcp", "127.0.0.1", "5432", "/usr/lib/postgresql/15/bin/postgres", "postgres", "postgresql-15"),
       ("tcp", "fd00::5", "22", "/usr/sbin/sshd (deleted)", "sshd", "-")]


class ExposureTest(unittest.TestCase):
    def test_scope(self):
        s = exposure.scope
        self.assertEqual([s("0.0.0.0"), s("::"), s("127.0.0.1"), s("::1"), s("fd12::3"), s("192.0.2.1"),
                          s("198.51.100.7"), s("fe80::1"), s("::ffff:127.0.0.1")],
                         ["any", "any", "loopback", "loopback", "private", "public", "public", "private", "loopback"])
        # /proc/net/tcp6 words, little-endian: ::1, 2001:db8::1 (public by routing) and fd00::1 (unique-local)
        self.assertEqual(s("v6:00000000000000000000000001000000"), "loopback")
        self.assertEqual(s("v6:B80D0120000000000000000001000000"), "public")
        self.assertEqual(s("v6:000000FD000000000000000001000000"), "private")

    def test_ingest_and_coverage(self):
        with TempDir() as tmp:
            db = make_db(tmp)
            inventory.ingest_text(db, text(WEB, facts=[("kmod.sctp", "loadable"), ("kmod.dccp", "absent"),
                                                       ("nginx.features", "http2 http3"),
                                                       ("nginx.conf_dirs", "/etc/nginx")]), SYSTEM, host_id="syn-exp")
            h = db.one("SELECT * FROM hosts WHERE id='syn-exp'")
            e = exposure.host_exposure(h["facts"])
            self.assertEqual(e["derived"], "internet")  # wildcard binds on a host with a public address
            self.assertEqual(sorted((x["proto"], x["port"]) for x in e["public"]), [("tcp", 443), ("udp", 443)])
            reach = {(x["proto"], x["port"]): x["reach"] for x in e["listeners"]}
            self.assertEqual((reach[("tcp", 5432)], reach[("tcp", 22)]), ("loopback", "private"))
            self.assertEqual(exposure.effective_exposure(h), ("internet", "listeners"))
            self.assertEqual([x["port"] for x in exposure.listeners_of(e, {"nginx"}, "nginx-core")], [443, 443])

            cov = coverage(db)
            self.assertEqual([p["host"] for p in cov["public_listeners"]], ["syn-exp"])
            self.assertIn("no 'exposure' label", cov["public_listeners"][0]["hint"])
            self.assertEqual(cov["replaced_binaries_running"][0]["host"], "syn-exp")
            self.assertIn("sshd (deleted)", cov["replaced_binaries_running"][0]["listeners"][0])
            self.assertEqual(cov["autoload_kernel_modules"][0]["modules"], {"sctp": "loadable"})
            facts = json.loads(h["facts"])
            self.assertEqual(facts["nginx.features"], "http2 http3")

            # a label wins over the listeners
            from fleetvuln import config
            from helpers import HUMAN
            config.apply(db, {"hosts": [{"id": "syn-exp", "labels": {"exposure": "internal"}}]}, HUMAN)
            h = db.one("SELECT * FROM hosts WHERE id='syn-exp'")
            self.assertEqual(exposure.effective_exposure(h), ("internal", "label"))

            # the next collection no longer sees nginx: its stale facts go, the listeners are replaced
            inventory.ingest_text(db, text([], facts=[("kmod.sctp", "blocked")]), SYSTEM, host_id="syn-exp")
            facts = json.loads(db.one("SELECT facts FROM hosts WHERE id='syn-exp'")["facts"])
            self.assertNotIn("nginx.features", facts)
            self.assertEqual(facts["kmod.sctp"], "blocked")
            self.assertEqual(exposure.host_exposure(facts)["derived"], "local-only")

            # a collection without the exposure section: unknown, not "nothing listens"
            inventory.ingest_text(db, text(WEB, exposure_ran=False), SYSTEM, host_id="syn-exp")
            facts = json.loads(db.one("SELECT facts FROM hosts WHERE id='syn-exp'")["facts"])
            self.assertEqual(exposure.host_exposure(facts)["derived"], "unknown")
            self.assertEqual(coverage(db)["exposure_not_collected"], ["syn-exp"])

    def test_private_only_host(self):
        with TempDir() as tmp:
            db = make_db(tmp)
            inventory.ingest_text(db, text(WEB[:1], addresses="fd00::5"), SYSTEM, host_id="syn-exp")
            e = exposure.host_exposure(db.one("SELECT facts FROM hosts WHERE id='syn-exp'")["facts"])
            self.assertEqual(e["derived"], "internal")
            self.assertIn("NAT", e["note"])

    def test_push_token_keeps_observations(self):
        m = inventory.restrict_push_manifest({"host": {"id": "x", "labels": {"exposure": "internal"}},
                                              "facts": {"kmod.sctp": "blocked", "nginx.features": "http2",
                                                        "eol_override": True, "container": "1"},
                                              "exposure": {"listeners": [], "addresses": []}})
        self.assertEqual(m["facts"], {"kmod.sctp": "blocked", "nginx.features": "http2", "container": "1"})
        self.assertNotIn("labels", m["host"])
        self.assertIn("exposure", m)

    def test_malformed_input(self):
        self.assertIsNone(inventory._clean_exposure("x"))
        e = inventory._clean_exposure({"listeners": [{"port": "x"}, "y", {"port": 80, "address": "0.0.0.0"}],
                                       "addresses": "203.0.113.1"})
        self.assertEqual(([x["port"] for x in e["listeners"]], e["addresses"]), ([80], []))
        p = inventory.parse_collector_output(text([("tcp", "0.0.0.0", "notaport", "-", "-", "-")]))
        self.assertEqual(p["exposure"]["listeners"], [])
        self.assertTrue(any("malformed" in w for w in p["warnings"]))


if __name__ == "__main__":
    unittest.main()
