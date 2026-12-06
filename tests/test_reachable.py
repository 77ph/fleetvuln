"""Internet priority goes to what is reachable from the internet, not to every finding on an internet-facing host."""
import unittest

from helpers import HUMAN, TempDir, aff, make_db, osv

from fleetvuln import attack_paths, config, inventory
from fleetvuln.correlate import runner
from fleetvuln.cycle import reprioritize_if_inputs_changed
from fleetvuln.db import SYSTEM, loads
from fleetvuln.feeds.base import Fetcher
from fleetvuln.feeds.osv import OSVSource

NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
LOCAL = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
PKGS = [("nginx-core", "1.22.1-9", "nginx"), ("libssl3", "3.0.15-1~deb12u1", "openssl"),
        ("libcurl4", "7.88.1-10+deb12u8", "curl"), ("php8.2-fpm", "8.2.26-1~deb12u1", "php8.2"),
        ("postgresql-15", "15.10-0+deb12u1", "postgresql-15"), ("sudo", "1.9.13p3-1+deb12u1", "sudo")]
PUBLIC_NGINX = [("tcp", "0.0.0.0", "443", "/usr/sbin/nginx", "nginx", "nginx-core"),
                ("tcp", "127.0.0.1", "5432", "/usr/lib/postgresql/15/bin/postgres", "postgres", "postgresql-15"),
                ("tcp", "127.0.0.1", "9000", "/usr/sbin/php-fpm8.2", "php-fpm8.2", "php8.2-fpm")]


def text(listeners=None, addresses="203.0.113.20"):
    lines = ["#fleetvuln-inventory 1", "M\thostname\tsyn-front", "M\tmachine_id\tmid-syn-front",
             "M\tos.id\tdebian", "M\tos.version_id\t12", f"M\taddresses\t{addresses}",
             "M\tkernel.release\t6.1.0-28-amd64", "M\tkernel.version\t#1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1",
             "P\tdeb\tlinux-image-6.1.0-28-amd64\t6.1.119-1\tlinux-signed-amd64 (6.1.119+1)\tamd64"]
    lines += [f"P\tdeb\t{n}\t{v}\t{s}\tamd64" for n, v, s in PKGS]
    if listeners is not None:
        lines.append("M\texposure\t1")
        lines += ["S\t" + "\t".join(x) for x in listeners]
    return "\n".join(lines) + "\n"


class ReachableTest(unittest.TestCase):
    def build(self, tmp, label, listeners):
        db = make_db(tmp)
        if label:
            config.apply(db, {"hosts": [{"id": "syn-front", "labels": {"exposure": label}}]}, HUMAN)
        inventory.ingest_text(db, text(listeners), SYSTEM, host_id="syn-front")
        o = OSVSource(db, {}, Fetcher(offline=True), tmp)
        for i, (src, vec) in enumerate([("nginx", NET), ("openssl", NET), ("curl", NET), ("php8.2", NET),
                                        ("postgresql-15", NET), ("sudo", LOCAL), ("linux", NET), ("linux", LOCAL)]):
            o.import_record(osv(f"DSA-R-{i}", [f"CVE-2099-{7100 + i}"], [aff("Debian:12", src)], severity=vec))
        o.mark_families_synced()
        runner.correlate(db, log=lambda m: None)
        return db

    def prio(self, db):
        return {r["vuln_id"]: r["priority"] for r in db.q("SELECT vuln_id, priority FROM findings")}

    def notes(self, db, vid):
        return [n for n in loads(db.one("SELECT explanation FROM findings WHERE vuln_id=?", (vid,))[0])["notes"]
                if n.endswith("(reachability)")]

    def test_listeners_decide(self):
        for label in ("internet", None):  # the operator's label, or derived from listeners on a public address
            with self.subTest(label=label), TempDir() as tmp:
                db = self.build(tmp, label, PUBLIC_NGINX)
                self.assertEqual(self.prio(db), {
                    "CVE-2099-7100": "P1",  # nginx listens on 0.0.0.0:443
                    "CVE-2099-7101": "P1",  # libssl3: reached through the public TLS listener
                    "CVE-2099-7102": "P2",  # curl: a client, nothing listens
                    "CVE-2099-7103": "P1",  # php8.2: behind the web server
                    "CVE-2099-7104": "P2",  # postgresql: loopback only
                    "CVE-2099-7105": "P3",  # sudo: local (CVSS 7.8, high)
                    "CVE-2099-7106": "P1",  # a network-exploitable kernel flaw
                    "CVE-2099-7107": "P3"})  # a local kernel flaw (an attack path's business, not this rule's)
                self.assertIn("listens: /usr/sbin/nginx tcp 0.0.0.0:443 (public)", self.notes(db, "CVE-2099-7100")[0])
                self.assertIn("does not listen on a public address", self.notes(db, "CVE-2099-7104")[0])
                self.assertIn("AV:L", self.notes(db, "CVE-2099-7105")[0])
                esc = sorted(r["subject"].split(" ")[1] for r in db.q(
                    "SELECT subject FROM escalations WHERE rule='critical-internet'"))
                self.assertEqual(esc, ["linux", "nginx", "openssl", "php8.2"])  # not curl, not postgresql

    def test_internal_host_and_no_listeners(self):
        with TempDir() as tmp:
            db = self.build(tmp, "internal", PUBLIC_NGINX)
            self.assertEqual(set(self.prio(db).values()), {"P2", "P3"})  # never the internet rules
            self.assertEqual(self.notes(db, "CVE-2099-7100"), [])  # no internet exposure: nothing to say
        with TempDir() as tmp:  # labelled internet, listeners not collected: judged by name
            db = self.build(tmp, "internet", None)
            p = self.prio(db)
            self.assertEqual((p["CVE-2099-7100"], p["CVE-2099-7102"], p["CVE-2099-7104"]), ("P1", "P2", "P1"))
            self.assertIn("listeners not collected", self.notes(db, "CVE-2099-7104")[0])

    def test_collector_without_root(self):
        anon = [("tcp", "0.0.0.0", "5432", "-", "-", "-")]  # another user's process: not named
        with TempDir() as tmp:
            db = self.build(tmp, None, anon)
            p = self.prio(db)
            self.assertEqual((p["CVE-2099-7104"], p["CVE-2099-7102"]), ("P1", "P2"))
            self.assertIn("on its port is not attributed", self.notes(db, "CVE-2099-7104")[0])
            # nothing on a web port: php and nginx are not reached through the database port
            self.assertEqual((p["CVE-2099-7103"], p["CVE-2099-7100"]), ("P2", "P2"))
        snmp = [("udp", "0.0.0.0", "161", "-", "-", "-")]
        with TempDir() as tmp:
            db = self.build(tmp, None, snmp)
            self.assertEqual({k: v for k, v in self.prio(db).items() if v == "P1"}, {"CVE-2099-7106": "P1"})
            self.assertIn("no public web listener", self.notes(db, "CVE-2099-7103")[0])
        web = [("tcp", "0.0.0.0", "443", "-", "-", "-")]
        with TempDir() as tmp:
            db = self.build(tmp, None, web)
            p = self.prio(db)
            self.assertEqual((p["CVE-2099-7100"], p["CVE-2099-7101"], p["CVE-2099-7103"], p["CVE-2099-7104"]),
                             ("P1", "P1", "P1", "P2"))

    def test_client_package_is_not_a_service(self):
        from fleetvuln.exposure import reachable
        with TempDir() as tmp:
            db = self.build(tmp, "internet", [("tcp", "0.0.0.0", "22", "-", "-", "-")])
            host = db.one("SELECT * FROM hosts WHERE id='syn-front'")
            comp = {"name": "openssh-client", "source_name": "openssh", "upstream": "openssh", "class": "package",
                    "path": None}
            server = dict(comp, name="openssh-server")
            vuln = {"cvss_vector": NET}
            self.assertEqual(reachable(host, comp, vuln), (False, "a client or tool package: it does not listen"))
            self.assertTrue(reachable(host, server, vuln)[0])
            row = {"comp_name": "openssh-client", "source_name": "openssh", "comp_class": "package",
                   "cvss_vector": NET, "summary": ""}
            self.assertIsNone(attack_paths.classify(row))  # a client is never an entry
            self.assertEqual(attack_paths.classify(dict(row, comp_name="openssh-server")), ("entry", "cvss"))

    def test_nat_label_counts_private_listeners(self):
        with TempDir() as tmp:
            db = make_db(tmp)
            config.apply(db, {"hosts": [{"id": "syn-front", "labels": {"exposure": "internet"}}]}, HUMAN)
            inventory.ingest_text(db, text([("tcp", "0.0.0.0", "443", "/usr/sbin/nginx", "nginx", "nginx-core")],
                                           addresses="fd00::20"), SYSTEM, host_id="syn-front")
            o = OSVSource(db, {}, Fetcher(offline=True), tmp)
            o.import_record(osv("DSA-N-1", ["CVE-2099-7200"], [aff("Debian:12", "nginx")], severity=NET))
            o.mark_families_synced()
            runner.correlate(db, log=lambda m: None)
            self.assertEqual(self.prio(db), {"CVE-2099-7200": "P1"})

    def test_listener_change_reprioritizes(self):
        with TempDir() as tmp:
            db = self.build(tmp, None, PUBLIC_NGINX)
            reprioritize_if_inputs_changed(db, log=lambda m: None)
            self.assertIsNone(reprioritize_if_inputs_changed(db, log=lambda m: None))
            # nginx now behind a load balancer, bound to loopback: no re-correlation, but the priority follows
            inventory.ingest_text(db, text([("tcp", "127.0.0.1", "8443", "/usr/sbin/nginx", "nginx", "nginx-core")]),
                                  SYSTEM, host_id="syn-front")
            self.assertTrue(reprioritize_if_inputs_changed(db, log=lambda m: None))
            self.assertEqual(self.prio(db)["CVE-2099-7100"], "P2")

    def test_attack_path_needs_a_listening_entry(self):
        with TempDir() as tmp:
            db = self.build(tmp, "internet", PUBLIC_NGINX)
            p = {x["host"]: x for x in attack_paths.find(db)}["syn-front"]
            self.assertEqual((p["priority"], p["exposure"]), ("P1", "internet"))
            self.assertNotIn("libcurl4", [e["component"] for e in p["entries"]])
        with TempDir() as tmp:
            db = self.build(tmp, "internet", [("tcp", "127.0.0.1", "8443", "/usr/sbin/nginx", "nginx", "nginx-core")])
            p = {x["host"]: x for x in attack_paths.find(db)}["syn-front"]
            self.assertEqual(p["priority"], "P2")
            self.assertIn("not listening publicly", p["exposure"])
        with TempDir() as tmp:  # the only entry is possibly-affected: shown, not an incident
            db = self.build(tmp, "internet", PUBLIC_NGINX)
            with db.tx() as c:
                c.execute("UPDATE findings SET verdict='possibly-affected' WHERE vuln_id IN ('CVE-2099-7100',"
                          " 'CVE-2099-7101', 'CVE-2099-7103')")
            p = {x["host"]: x for x in attack_paths.find(db)}["syn-front"]
            self.assertEqual((p["kind"], p["priority"]), ("remote-to-root", "P2"))


if __name__ == "__main__":
    unittest.main()
