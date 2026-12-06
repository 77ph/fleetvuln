"""Attack paths: a remote unauthenticated entry plus a local escalation on one host leads the briefing."""
import unittest

from helpers import HUMAN, TempDir, aff, make_db, osv

from fleetvuln import attack_paths, briefing, config, inventory
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM
from fleetvuln.feeds.base import Fetcher
from fleetvuln.feeds.osv import OSVSource

REMOTE = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"       # pre-auth network, high impact
REMOTE_UI = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"    # needs a user: not an entry
LOCAL = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"        # local privilege escalation
LOCAL_DOS = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H"    # local, availability only: not an escalation


def host_text(name, pkgs):
    lines = ["#fleetvuln-inventory 1", f"M\thostname\t{name}", f"M\tmachine_id\tmid-{name}",
             "M\tos.id\tdebian", "M\tos.version_id\t12",
             "M\tkernel.release\t6.1.0-28-amd64", "M\tkernel.version\t#1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1",
             "P\tdeb\tlinux-image-6.1.0-28-amd64\t6.1.119-1\tlinux-signed-amd64 (6.1.119+1)\tamd64"]
    lines += [f"P\tdeb\t{n}\t{v}\t{src}\tamd64" for n, v, src in pkgs]
    return "\n".join(lines) + "\n"


class AttackPathTest(unittest.TestCase):
    def build(self, tmp):
        db = make_db(tmp)
        config.apply(db, {"hosts": [{"id": "syn-web", "labels": {"exposure": "internet"}},
                                    {"id": "syn-int", "labels": {"exposure": "internal"}},
                                    {"id": "syn-desk", "labels": {"exposure": "internet"}}]}, HUMAN)
        web = [("nginx-core", "1.22.1-9", "nginx"), ("sudo", "1.9.13p3-1", "sudo")]
        inventory.ingest_text(db, host_text("syn-web", web), SYSTEM, host_id="syn-web")
        inventory.ingest_text(db, host_text("syn-int", [("nginx-core", "1.22.1-9", "nginx")]), SYSTEM, host_id="syn-int")
        inventory.ingest_text(db, host_text("syn-desk", [("libviewer1", "1.0-1", "libviewer")]), SYSTEM,
                              host_id="syn-desk")
        o = OSVSource(db, {}, Fetcher(offline=True), tmp)
        o.import_record(osv("DSA-P-1", ["CVE-2099-8001"], [aff("Debian:12", "nginx")], severity=REMOTE,
                            published="2099-01-10T00:00:00Z"))
        o.import_record(osv("DSA-P-2", ["CVE-2099-8002"], [aff("Debian:12", "sudo")], severity=LOCAL))
        o.import_record(osv("DSA-P-3", ["CVE-2099-8003"], [aff("Debian:12", "libviewer")], severity=REMOTE_UI))
        o.import_record(osv("DSA-P-4", ["CVE-2099-8004"], [aff("Debian:12", "sudo")], severity=LOCAL_DOS))
        # a kernel CVE without any CVSS yet: its description decides
        o.import_record(osv("DEBIAN-CVE-2099-8005", ["CVE-2099-8005"], [aff("Debian:12", "linux")],
                            summary="sctp: a use-after-free in the send path after a connect wait"))
        o.import_record(osv("DEBIAN-CVE-2099-8006", ["CVE-2099-8006"], [aff("Debian:12", "linux")],
                            summary="net: fix a warning in a debug message"))
        o.mark_families_synced()
        runner.correlate(db, log=lambda m: None)
        return db

    def test_paths(self):
        from datetime import datetime, timezone
        with TempDir() as tmp:
            db = self.build(tmp)
            paths = {p["host"]: p for p in attack_paths.find(db, now=datetime(2099, 1, 15, tzinfo=timezone.utc))}
            self.assertNotIn("syn-desk", paths)  # user interaction needed, and not a network service

            web = paths["syn-web"]
            self.assertEqual((web["kind"], web["priority"], web["exposure"]), ("remote-to-root", "P1", "internet"))
            self.assertTrue(web["fresh"])
            self.assertEqual([e["vuln"] for e in web["entries"]], ["CVE-2099-8001"])
            esc = {e["vuln"]: e["basis"] for e in web["escalations"]}
            self.assertEqual(esc, {"CVE-2099-8002": "cvss", "CVE-2099-8005": "description (no CVSS yet)"})
            self.assertIn("remote code execution to root", web["story"])
            self.assertTrue(web["fix_units"]["entry"] and web["fix_units"]["escalation"])

            # internal host: the same chain, lower urgency
            self.assertEqual((paths["syn-int"]["kind"], paths["syn-int"]["priority"]), ("remote-to-root", "P2"))

            # a month later the entry is no longer fresh, but an internet path to root stays P1
            later = {p["host"]: p for p in attack_paths.find(db, now=datetime(2099, 3, 1, tzinfo=timezone.utc))}
            self.assertFalse(later["syn-web"]["fresh"])
            self.assertEqual(later["syn-web"]["priority"], "P1")

    def test_briefing_and_mitigated(self):
        with TempDir() as tmp:
            db = self.build(tmp)
            b = briefing.build(db)
            self.assertEqual(b["attack_paths"][0]["host"], "syn-web")
            self.assertEqual(b["summary"]["attack_paths_by_priority"].get("P1"), 1)
            self.assertTrue(any("attack path" in h for h in b["hints"]))
            self.assertEqual(briefing.compact(b)["attack_paths"][0]["kind"], "remote-to-root")
            # the entry is mitigated (not exploitable here): no path from outside any more
            with db.tx() as c:
                c.execute("UPDATE findings SET state='mitigated' WHERE host_id='syn-web' AND vuln_id='CVE-2099-8001'")
            self.assertNotIn("syn-web", {p["host"] for p in attack_paths.find(db)})

    def test_anchor(self):
        """A path is P1 only on an affected entry of high severity (or KEV); the story names that entry."""
        with TempDir() as tmp:
            db = self.build(tmp)
            with db.tx() as c:  # the only affected entry drops to medium; a KEV entry that is only possibly-affected
                c.execute("UPDATE findings SET severity='medium' WHERE vuln_id='CVE-2099-8001' AND host_id='syn-web'")
            o = OSVSource(db, {}, Fetcher(offline=True), tmp)
            o.import_record(osv("DSA-P-9", ["CVE-2099-8009"], [aff("Debian:12", "nginx")], severity=REMOTE))
            o.mark_families_synced()
            runner.correlate(db, log=lambda m: None)
            with db.tx() as c:
                c.execute("UPDATE vulns SET kev=1 WHERE id='CVE-2099-8009'")
                c.execute("UPDATE findings SET verdict='possibly-affected' WHERE vuln_id='CVE-2099-8009'")
                c.execute("UPDATE findings SET severity='medium' WHERE vuln_id='CVE-2099-8001'")
            web = {p["host"]: p for p in attack_paths.find(db)}["syn-web"]
            self.assertEqual(web["entries"][0]["vuln"], "CVE-2099-8001")  # affected first, before the KEV one
            self.assertEqual(web["priority"], "P2")                         # medium: does not anchor a P1 path
            with db.tx() as c:
                c.execute("UPDATE findings SET severity='high' WHERE vuln_id='CVE-2099-8001'")
            self.assertEqual({p["host"]: p for p in attack_paths.find(db)}["syn-web"]["priority"], "P1")

    def test_vectors(self):
        v = attack_paths.vector
        self.assertTrue(attack_paths.is_entry_vector(v("CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")))
        self.assertFalse(attack_paths.is_entry_vector(v("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H")))
        self.assertTrue(attack_paths.is_entry_vector(v("AV:N/AC:L/Au:N/C:C/I:C/A:C")))
        self.assertFalse(attack_paths.is_entry_vector(v("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")))
        self.assertTrue(attack_paths.is_escalation_vector(v(LOCAL)))
        self.assertFalse(attack_paths.is_escalation_vector(v(LOCAL_DOS)))
        self.assertFalse(attack_paths.is_escalation_vector(v("CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H")))


if __name__ == "__main__":
    unittest.main()


class AttackPathEscalationTest(unittest.TestCase):
    """A P1 path is escalated once per host, notified once, cleared when it is gone, reopened when it is back."""

    def test_lifecycle(self):
        import os
        from datetime import datetime, timezone
        from fleetvuln.cycle import run_cycle
        from fleetvuln.findings import Findings
        with TempDir() as tmp:
            db = AttackPathTest().build(tmp)
            out = os.path.join(tmp, "notified.log")
            config.apply(db, {"feeds": {"offline": True, "osv": {"enabled": False}, "nvd": {"enabled": False},
                                        "kev": {"enabled": False}},
                              "notify": {"sink": {"type": "command", "events": ["escalation"],
                                                  "argv": ["sh", "-c", f"cat >> {out}; echo >> {out}"]}}}, HUMAN)

            def path_esc():
                return db.q("SELECT * FROM escalations WHERE rule='attack-path' ORDER BY id")

            def sent():
                with open(out) as f:
                    return [ln for ln in f.read().splitlines() if "attack path" in ln]
            r = run_cycle(db, tmp, feeds=False, log=lambda *a: None)
            self.assertEqual(r["stats"]["attack_paths"]["raised"], 1)  # syn-web only: syn-int's path is P2
            e = path_esc()
            self.assertEqual([(x["subject"], x["state"]) for x in e], [("attack path (remote-to-root) on syn-web", "open")])
            self.assertIn("remote code execution to root", e[0]["reason"])
            self.assertIn("h before this escalation", e[0]["reason"])
            self.assertEqual(len(sent()), 1)

            run_cycle(db, tmp, feeds=False, log=lambda *a: None)  # nothing changed: no update, no resend
            self.assertEqual(len(sent()), 1)
            self.assertEqual(path_esc()[0]["seq"], e[0]["seq"])

            # the policy's own answering does not touch it
            self.assertEqual(Findings(db).answer_escalations(), 0)

            # the entry is fixed (here: closed by a human): the path is gone, the escalation cleared
            with db.tx() as c:
                c.execute("UPDATE findings SET state='closed' WHERE host_id='syn-web' AND vuln_id='CVE-2099-8001'")
            r = run_cycle(db, tmp, feeds=False, log=lambda *a: None)
            self.assertEqual(r["stats"]["attack_paths"]["cleared"], 1)
            self.assertEqual(path_esc()[0]["state"], "cleared")
            self.assertIn("no attack path", path_esc()[0]["clear_reason"])

            # it comes back (a regression reopens the finding): reopened and notified again
            with db.tx() as c:
                c.execute("UPDATE findings SET state='new' WHERE host_id='syn-web' AND vuln_id='CVE-2099-8001'")
            r = run_cycle(db, tmp, feeds=False, log=lambda *a: None)
            self.assertEqual(r["stats"]["attack_paths"]["reopened"], 1)
            self.assertEqual((path_esc()[0]["state"], path_esc()[0]["reopens"]), ("open", 1))
            self.assertEqual(len(sent()), 2)

            # policy: escalate P2 paths too -> the internal host gets one; null turns it off
            pol = config.export(db)["policy"] or {}
            pol.setdefault("defaults", {})["escalate_attack_paths"] = "P2"
            config.apply(db, {"policy": pol}, HUMAN)
            from fleetvuln import attack_paths as ap
            ap.sync_escalations(db, now=datetime(2099, 1, 15, tzinfo=timezone.utc))
            self.assertEqual(sorted(x["subject"] for x in path_esc() if x["state"] == "open"),
                             ["attack path (remote-to-root) on syn-int", "attack path (remote-to-root) on syn-web"])
            pol["defaults"]["escalate_attack_paths"] = None
            config.apply(db, {"policy": pol}, HUMAN)
            self.assertEqual(ap.sync_escalations(db)["cleared"], 2)

    def test_policy_validation(self):
        from fleetvuln.policy import validate_policy
        self.assertTrue(validate_policy({"defaults": {"escalate_attack_paths": "P5"}}))
        self.assertFalse(validate_policy({"defaults": {"escalate_attack_paths": None}}))
