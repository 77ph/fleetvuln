"""The host firewall (firewall.py): a listening port its filter table drops for a new connection from the internet is
not reached from there. Only plain cases count as closed: anything not understood leaves the port as it was."""
import unittest

from helpers import HUMAN, TempDir, make_db

from fleetvuln import config, firewall as F, inventory
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM, loads

UFW = """*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:ufw-before-input - [0:0]
:ufw-not-local - [0:0]
:ufw-user-input - [0:0]
:ufw-after-input - [0:0]
:ufw-skip-to-policy-input - [0:0]
-A INPUT -j ufw-before-input
-A INPUT -j ufw-after-input
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-input -m conntrack --ctstate INVALID -j DROP
-A ufw-before-input -p icmp -m icmp --icmp-type 8 -j ACCEPT
-A ufw-before-input -p udp -m udp --sport 67 --dport 68 -j ACCEPT
-A ufw-before-input -j ufw-not-local
-A ufw-before-input -j ufw-user-input
-A ufw-not-local -m addrtype --dst-type LOCAL -j RETURN
-A ufw-not-local -m limit --limit 3/min -j LOG
-A ufw-not-local -j DROP
-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT
-A ufw-user-input -p tcp -m multiport --dports 80,443,8000:8100 -m comment --comment "web ports" -j ACCEPT
-A ufw-user-input -s 198.51.100.0/24 -p tcp -m tcp --dport 5432 -j ACCEPT
-A ufw-after-input -p udp -m udp --dport 137 -j ufw-skip-to-policy-input
-A ufw-skip-to-policy-input -j DROP
COMMIT""".splitlines()


def ruleset(body: str, policy="DROP", chains=()) -> dict:
    head = ["*filter", f":INPUT {policy} [0:0]"] + [f":{c} - [0:0]" for c in chains]
    return F.parse(head + body.strip().splitlines() + ["COMMIT"])


class RuleTest(unittest.TestCase):
    def test_ufw(self):
        fw = F.parse(UFW)
        st = {p: F.port_state(fw, "tcp", p) for p in (22, 80, 443, 8050, 5432, 6379, 3306)}
        self.assertEqual(st, {22: "open", 80: "open", 443: "open", 8050: "open",
                              5432: "open",           # allowed from some addresses: the attacker may be one of them
                              6379: "filtered", 3306: "filtered"})
        self.assertEqual(F.port_state(fw, "udp", 68), "open")
        self.assertEqual(F.port_state(fw, "udp", 161), "filtered")

    def test_policy_accept_and_forward_only_rules(self):
        fw = ruleset("-A FORWARD -j DOCKER-USER\n-A DOCKER-USER -j RETURN", "ACCEPT", ["FORWARD", "DOCKER-USER"])
        self.assertEqual(F.port_state(fw, "tcp", 6379), "open")

    def test_conditions(self):
        fw = ruleset("""
-A INPUT -p tcp ! --dport 22 -j DROP
-A INPUT -p tcp --dport 9000 -m recent --rcheck -j ACCEPT
""", "ACCEPT")
        self.assertEqual(F.port_state(fw, "tcp", 6379), "filtered")   # not 22: dropped
        self.assertEqual(F.port_state(fw, "tcp", 22), "open")         # 22 falls through to ACCEPT
        self.assertEqual(F.port_state(fw, "udp", 6379), "open")       # the rule is for tcp
        fw = ruleset("-A INPUT -s 192.0.2.0/24 -j DROP\n-A INPUT -i eth0 -j DROP", "ACCEPT")
        self.assertEqual(F.port_state(fw, "tcp", 80), "open")         # neither surely matches every source/interface
        fw = ruleset("-A INPUT ! -i lo -p tcp --dport 6379 -j REJECT", "ACCEPT")
        self.assertEqual(F.port_state(fw, "tcp", 6379), "filtered")

    def test_goto_and_return(self):
        fw = ruleset("""
-A INPUT -p tcp --dport 80 -g WEB
-A INPUT -j ACCEPT
-A WEB -s 192.0.2.1 -j ACCEPT
""", "DROP", ["WEB"])
        # running out of a goto target ends INPUT: the policy drops it, unless the source is the one accepted
        self.assertEqual(F.port_state(fw, "tcp", 80), "open")
        fw = ruleset("-A INPUT -p tcp --dport 80 -g WEB\n-A INPUT -j ACCEPT\n-A WEB -j LOG", "DROP", ["WEB"])
        self.assertEqual(F.port_state(fw, "tcp", 80), "filtered")
        self.assertEqual(F.port_state(fw, "tcp", 81), "open")

    def test_not_understood_is_unknown(self):
        self.assertEqual(F.port_state(ruleset("-A INPUT -j TARPIT"), "tcp", 80), "unknown")
        loop = ruleset("-A INPUT -j A\n-A A -j B\n-A B -j A", "DROP", ["A", "B"])
        self.assertEqual(F.port_state(loop, "tcp", 80), "unknown")
        self.assertIsNone(F.parse(["*filter", ":INPUT DROP [0:0]", "-A INPUT -j ACCEPT"]))   # no COMMIT
        self.assertEqual(F.port_state(None, "tcp", 80), "unknown")

    def test_families(self):
        closed = ruleset("")
        self.assertEqual(F.listener_state({"proto": "tcp", "address": "0.0.0.0", "port": 80}, {4: closed}, set()),
                         "filtered")
        # a dual-stack listener: IPv6 has no netfilter table loaded at all
        self.assertEqual(F.listener_state({"proto": "tcp", "address": "::", "port": 80}, {4: closed}, {6}), "open")
        self.assertEqual(F.listener_state({"proto": "tcp", "address": "::", "port": 80}, {4: closed}, set()),
                         "unknown")
        self.assertEqual(F.listener_state({"proto": "tcp", "address": "*", "port": 80}, {4: closed, 6: closed},
                                          set()), "filtered")
        self.assertEqual(F.listener_state({"proto": "tcp", "address": "0.0.0.0", "port": 80,
                                           "exe": "/usr/bin/docker-proxy"}, {4: closed}, set()), "")


def text(rules=UFW, v6="none"):
    lines = ["#fleetvuln-inventory 1", "M\thostname\tsyn-fw", "M\tmachine_id\tmid-syn-fw", "M\tos.id\tdebian",
             "M\tos.version_id\t12", "M\taddresses\t203.0.113.85", "M\texposure\t1", f"M\tfact.firewall.v6\t{v6}",
             "S\ttcp\t0.0.0.0\t443\t/usr/sbin/nginx\tnginx\tnginx-core\twww-data",
             "S\ttcp\t0.0.0.0\t6379\t/usr/bin/redis-server\tredis-server\tredis-server\tredis",
             "A\tredis\toff\t/usr/bin/redis-server\tno-password protected-mode-off",
             "R\tbegin\tiptables\t4"] + ["X\t" + r for r in rules] + ["R\tend"]
    return "\n".join(lines) + "\n"


class HostTest(unittest.TestCase):
    def test_listeners_marked(self):
        m = inventory.parse_collector_output(text())
        fw = {x["port"]: x.get("firewall") for x in m["exposure"]["listeners"]}
        self.assertEqual(fw, {443: "open", 6379: "filtered"})

    def test_dropped_port_is_not_reached(self):
        with TempDir() as tmp:
            db = make_db(tmp)
            config.apply(db, {"hosts": [{"id": "syn-fw"}]}, HUMAN)
            inventory.ingest_text(db, text(), SYSTEM, host_id="syn-fw")
            runner.correlate(db, log=lambda m: None)
            r = db.one("SELECT * FROM findings WHERE vuln_id='FV-EXPOSURE-REDIS'")
            e = loads(r["explanation"])["reachability"]
            self.assertEqual(e["state"], "unreachable")
            self.assertIn("the host firewall drops new connections to it", e["why"])
            # the same host without the firewall's table read: back to reachable
            inventory.ingest_text(db, text(rules=[]).replace("M\tfact.firewall.v6\tnone\n", ""), SYSTEM,
                                  host_id="syn-fw")
            runner.correlate(db, log=lambda m: None)
            r = db.one("SELECT * FROM findings WHERE vuln_id='FV-EXPOSURE-REDIS'")
            self.assertEqual(loads(r["explanation"])["reachability"]["state"], "reachable")


if __name__ == "__main__":
    unittest.main()
