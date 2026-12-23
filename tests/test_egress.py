"""S7: the host firewall's OUTPUT chain. Whether the entry's user may connect out (a reverse shell, a download) and
reach the cloud metadata service; owner matches are judged per user. Only plain cases count."""
import unittest

import test_foothold
from test_foothold import text as fh_text

from fleetvuln import firewall as F, inventory


def ruleset(body: str, policy="ACCEPT", chains=()) -> dict:
    head = ["*filter", ":INPUT ACCEPT [0:0]", f":OUTPUT {policy} [0:0]"] + [f":{c} - [0:0]" for c in chains]
    return F.parse(head + body.strip().splitlines() + ["COMMIT"])


STRICT = """
-A OUTPUT -o lo -j ACCEPT
-A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A OUTPUT -d 127.0.0.0/8 -j ACCEPT
-A OUTPUT -p udp -m udp --dport 53 -j ACCEPT
-A OUTPUT -p tcp -m tcp --dport 443 -j ACCEPT
"""
METADATA_FOR_USERS = f"-A OUTPUT -d {F.METADATA}/32 -m owner ! --uid-owner 0 -j DROP"


class RuleTest(unittest.TestCase):
    def test_words(self):
        self.assertEqual(F.egress(ruleset(""), False, 33), [])                       # nothing filters
        self.assertEqual(F.egress(ruleset(STRICT, "DROP"), False, 33), ["egress-web-only", "metadata-blocked"])
        self.assertEqual(F.egress(ruleset(STRICT.replace("--dport 443", "--dport 8443"), "DROP"), False, 33),
                         ["egress-filtered", "metadata-blocked"])
        self.assertEqual(F.egress(ruleset(STRICT, "DROP"), True, 33), [])            # no IPv4 table loaded at all

    def test_owner_and_destination(self):
        fw = ruleset(METADATA_FOR_USERS)
        self.assertEqual(F.egress(fw, False, 33), ["metadata-blocked"])
        self.assertEqual(F.egress(fw, False, 0), [])                                 # root may
        self.assertEqual(F.egress(fw, False, None), [])                              # who: not known, so not closed
        fw = ruleset("-A OUTPUT -m owner --uid-owner 0-999 -j ACCEPT", "DROP")
        self.assertEqual(F.egress(fw, False, 33), [])
        self.assertIn("egress-filtered", F.egress(fw, False, 1000))
        # a destination this reader cannot judge (a name) may accept anything: not closed
        self.assertEqual(F.egress(ruleset("-A OUTPUT -d syn.example.internal -j ACCEPT", "DROP"), False, 33), [])

    def test_private_only_rules_do_not_open_the_internet(self):
        fw = ruleset("-A OUTPUT -d 127.0.0.0/8 -j ACCEPT\n-A OUTPUT -d fd00::/8 -j ACCEPT", "DROP")
        self.assertEqual(F.egress(fw, False, 33), ["egress-filtered", "metadata-blocked"])


def rules(body: str, policy="DROP") -> list:
    return ["X\t" + r for r in ["*filter", ":INPUT ACCEPT [0:0]", f":OUTPUT {policy} [0:0]"]
            + body.strip().splitlines() + ["COMMIT"]]


class IngestTest(unittest.TestCase):
    def test_user_words(self):
        m = inventory.parse_collector_output(fh_text(["U\twww-data\t33\t", "R\tbegin\tiptables\t4"]
                                                     + rules(STRICT) + ["R\tend"]))
        self.assertEqual(m["exposure"]["users"]["www-data"]["what"], ["egress-web-only", "metadata-blocked"])
        self.assertEqual(m["facts"]["firewall.egress"], "egress-web-only metadata-blocked")


class PathTest(test_foothold.PathTest):   # the same synthetic host and entry
    def test_metadata_blocked_drops_the_cloud_pivot(self):
        fw = ["R\tbegin\tiptables\t4"] + rules(METADATA_FOR_USERS, "ACCEPT") + ["R\tend"]
        p = self.paths(["U\twww-data\t33\t", "M\tfact.cloud\tamazon"] + fw)["syn-fh"]
        self.assertTrue(p["metadata_blocked"])
        self.assertEqual(p["pivots"], [])
        p = self.paths(["U\twww-data\t33\t", "M\tfact.cloud\tamazon"])["syn-fh"]
        self.assertEqual(p["pivots"][0]["what"], "cloud-amazon")          # no firewall read: the pivot stays

    def test_egress_in_the_story(self):
        fw = ["R\tbegin\tiptables\t4"] + rules(STRICT.replace("--dport 443", "--dport 8443")) + ["R\tend"]
        p = self.paths(["U\twww-data\t33\t"] + fw)["syn-fh"]
        self.assertEqual(p["egress"], "filtered")
        self.assertIn("outbound connections from the host are dropped by its firewall", p["story"])

    test_no_foothold_facts = test_docker_group_is_root = test_another_users_facts_do_not_count = None
    test_cloud_vm = test_exposure_is_an_entry = test_readable_secrets_are_pivots = None


if __name__ == "__main__":
    unittest.main()
