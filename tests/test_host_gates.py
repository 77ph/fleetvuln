"""What the host's own configuration rules out: blocked kernel modules, optional modules not enabled."""
import unittest

from helpers import HUMAN, TempDir, aff, make_db, osv

from fleetvuln import attack_paths, config, inventory
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM, loads
from fleetvuln.feeds.base import Fetcher
from fleetvuln.feeds.osv import OSVSource

NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
LOCAL = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"


def text(facts):
    lines = ["#fleetvuln-inventory 1", "M\thostname\tsyn-gate", "M\tmachine_id\tmid-syn-gate",
             "M\tos.id\tdebian", "M\tos.version_id\t12", "M\taddresses\t203.0.113.30",
             "M\tkernel.release\t6.1.0-28-amd64", "M\tkernel.version\t#1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1",
             "P\tdeb\tlinux-image-6.1.0-28-amd64\t6.1.119-1\tlinux-signed-amd64 (6.1.119+1)\tamd64",
             "P\tdeb\tnginx-core\t1.22.1-9\tnginx\tamd64", "M\texposure\t1",
             "S\ttcp\t0.0.0.0\t443\t/usr/sbin/nginx\tnginx\tnginx-core"]
    lines += [f"M\tfact.{k}\t{v}" for k, v in facts.items()]
    return "\n".join(lines) + "\n"


KERNEL = {"CVE-2099-7300": "In the Linux kernel, the following vulnerability has been resolved: sctp: fix a use-after-free in sctp_sendmsg",
          "CVE-2099-7301": "In the Linux kernel, the following vulnerability has been resolved: tipc: fix a use-after-free in the bearer code",
          "CVE-2099-7302": "In the Linux kernel, the following vulnerability has been resolved: netfilter: nf_tables: fix a use-after-free",
          # core IPv4 code; sctp is named only in passing, so the blocked sctp module says nothing about it
          "CVE-2099-7303": "In the Linux kernel, the following vulnerability has been resolved: ipv4: fix a leak in "
                           "ip_options_echo(), which sctp also calls"}
NGINX = {"CVE-2099-7310": "A flaw in the HTTP/2 implementation of nginx allows a remote attacker to execute code",
         "CVE-2099-7311": "A flaw in the ngx_mail module of nginx allows memory disclosure",
         "CVE-2099-7312": "A flaw in the HTTP/2 and HTTP/3 code of nginx",
         "CVE-2099-7313": "An off-by-one error in the nginx resolver"}


class HostGatesTest(unittest.TestCase):
    def build(self, tmp, facts):
        db = make_db(tmp)
        config.apply(db, {"hosts": [{"id": "syn-gate", "labels": {"exposure": "internet"}}]}, HUMAN)
        inventory.ingest_text(db, text(facts), SYSTEM, host_id="syn-gate")
        o = OSVSource(db, {}, Fetcher(offline=True), tmp)
        for cid, summary in KERNEL.items():
            o.import_record(osv(f"DEBIAN-{cid}", [cid], [aff("Debian:12", "linux")], severity=LOCAL, summary=summary))
        for cid, summary in NGINX.items():
            o.import_record(osv(f"DEBIAN-{cid}", [cid], [aff("Debian:12", "nginx")], severity=NET, summary=summary))
        o.mark_families_synced()
        runner.correlate(db, log=lambda m: None)
        return db

    def got(self, db):
        return {r["vuln_id"]: (loads(r["explanation"])["weak_evidence"] if loads(r["explanation"]).get("weak_evidence")
                               else None, r["effective_severity"], r["priority"])
                for r in db.q("SELECT * FROM findings")}

    def test_gates(self):
        with TempDir() as tmp:
            db = self.build(tmp, {"kmod.sctp": "blocked", "kmod.tipc": "loadable-blacklisted",
                                  "nginx.features": "http3", "nginx.conf_dirs": "/etc/nginx",
                                  "nginx.conf_files": "4"})
            g = self.got(db)
            self.assertEqual(g["CVE-2099-7300"], ("module-not-loadable", "low", "below-threshold"))
            self.assertEqual(g["CVE-2099-7301"][0], None)   # a blacklist line does not stop autoloading
            self.assertEqual(g["CVE-2099-7302"][0], None)   # not a protocol module
            self.assertEqual(g["CVE-2099-7303"][0], None)   # sctp only in passing: the fix is in ipv4
            self.assertEqual(g["CVE-2099-7310"], ("feature-off", "low", "below-threshold"))
            self.assertEqual(g["CVE-2099-7311"][0], "feature-off")
            self.assertEqual(g["CVE-2099-7312"], (None, "critical", "P1"))  # HTTP/3 is on
            self.assertEqual(g["CVE-2099-7313"], (None, "critical", "P1"))  # core code: always there
            notes = loads(db.one("SELECT explanation FROM findings WHERE vuln_id='CVE-2099-7310'")[0])["notes"]
            self.assertTrue(any("not enabled in its configuration (/etc/nginx; enabled: http3)" in n for n in notes))
            self.assertTrue(any("feature_off_cap" in n for n in notes))
            # weak evidence builds no attack path
            paths = attack_paths.find(db)
            entries = {e["vuln"] for p in paths for e in p["entries"]}
            self.assertNotIn("CVE-2099-7310", entries)
            self.assertNotIn("CVE-2099-7300", {e["vuln"] for p in paths for e in p["escalations"]})

    def test_kev_ruled_out_by_config(self):
        """Known exploited, but the host provably cannot be hit: P2 and no escalation, still listed and explained."""
        with TempDir() as tmp:
            db = make_db(tmp)
            config.apply(db, {"hosts": [{"id": "syn-gate", "labels": {"exposure": "internet"}}]}, HUMAN)
            facts = {"nginx.features": "", "nginx.conf_files": "3", "kmod.rds": "blocked"}
            inventory.ingest_text(db, text(facts), SYSTEM, host_id="syn-gate")
            o = OSVSource(db, {}, Fetcher(offline=True), tmp)
            o.import_record(osv("DEBIAN-CVE-2099-7320", ["CVE-2099-7320"], [aff("Debian:12", "nginx")], severity=NET,
                                summary="HTTP/2 rapid stream resets exhaust the server"))
            o.import_record(osv("DEBIAN-CVE-2099-7321", ["CVE-2099-7321"], [aff("Debian:12", "nginx")], severity=NET,
                                summary="A flaw in the nginx resolver"))
            o.mark_families_synced()
            with db.tx() as c:
                c.execute("UPDATE vulns SET kev=1 WHERE id IN ('CVE-2099-7320', 'CVE-2099-7321')")
            runner.correlate(db, log=lambda m: None)
            p = {r["vuln_id"]: r["priority"] for r in db.q("SELECT vuln_id, priority FROM findings")}
            self.assertEqual((p["CVE-2099-7320"], p["CVE-2099-7321"]), ("P2", "P1"))
            esc = {r["subject"] for r in db.q("SELECT subject FROM escalations WHERE rule='known-exploited'")}
            self.assertEqual(len(esc), 1)  # the resolver flaw only (one remediation unit)
            f = db.one("SELECT * FROM findings WHERE vuln_id='CVE-2099-7320'")
            self.assertEqual(f["state"], "new")
            self.assertTrue(any(n.endswith("(ruled out)") for n in loads(f["explanation"])["notes"]))
            # HTTP/2 turned on: known exploited again
            inventory.ingest_text(db, text(dict(facts, **{"nginx.features": "http2"})), SYSTEM, host_id="syn-gate")
            runner.correlate(db, log=lambda m: None)
            self.assertEqual(db.one("SELECT priority FROM findings WHERE vuln_id='CVE-2099-7320'")[0], "P1")

    def test_turned_on_and_not_collected(self):
        with TempDir() as tmp:
            db = self.build(tmp, {"kmod.sctp": "blocked", "nginx.features": "", "nginx.conf_files": "3"})
            self.assertEqual(self.got(db)["CVE-2099-7310"][0], "feature-off")  # nothing optional enabled
            # the module is unblocked and HTTP/2 turned on: the next collection lifts both
            inventory.ingest_text(db, text({"kmod.sctp": "loadable", "nginx.features": "http2",
                                            "nginx.conf_files": "3"}), SYSTEM,
                                  host_id="syn-gate")
            runner.correlate(db, log=lambda m: None)
            g = self.got(db)
            self.assertEqual((g["CVE-2099-7300"][0], g["CVE-2099-7310"]), (None, (None, "critical", "P1")))
        with TempDir() as tmp:  # older collector: no facts, no claim
            g = self.got(self.build(tmp, {}))
            self.assertEqual((g["CVE-2099-7300"][0], g["CVE-2099-7310"][0]), (None, None))
        with TempDir() as tmp:  # a collector that missed sites-enabled symlinks: an empty list proves nothing
            g = self.got(self.build(tmp, {"nginx.features": "", "nginx.conf_dirs": "/etc/nginx"}))
            self.assertEqual(g["CVE-2099-7310"], (None, "critical", "P1"))


if __name__ == "__main__":
    unittest.main()
