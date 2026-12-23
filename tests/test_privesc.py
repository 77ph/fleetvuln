"""S5: what root runs or trusts that the entry's user can change (writable root cron scripts, programs of enabled
root units, passwd/shadow/sudoers, an interpreter with a root-making capability) is a way to root; a writable
directory in root's PATH, setuid programs no package installed, risky file capabilities and NFS no_root_squash are
escalation candidates, listed but not proven."""
import unittest

import test_foothold
from test_foothold import text
from test_noauth import shell_run

from fleetvuln import inventory

START, END = "FS_KEY=", 'if [ "${FV_EXPOSURE:-1}" != 0 ]; then\n    meta exposure 1'


class CollectorTest(unittest.TestCase):
    def test_words_by_mode(self):
        # PRIVESC as pe_scan prints it: kind:mode:uid:gid:dirmode:diruid:dirgid
        body = ('PRIVESC="cron:-rwxr-xrwx:0:0:drwxr-xr-x:0:0\n'          # world-writable script root's cron runs
                'unit:-rwxr-xr-x:0:0:drwxrwxr-x:0:33\n'                     # its directory is writable by group 33
                'auth:-rw-r--r--:0:0:drwxrwxrwt:0:0\n'                      # sticky directory: not replaceable
                'capx:-rwxr-x---:0:33:drwxr-xr-x:0:0\n'                     # group 33 may run it
                'path:drwxr-xr-x:99998:0:drwxr-xr-x:0:0"\n'                 # owned by uid 99998
                'fh_user 99999; fh_user 99998\n')
        for sh, (out, err) in shell_run(START, END, body, {}).items():
            with self.subTest(sh=sh):
                self.assertEqual(err, "")
                a, b = [set(l.split("\t")[3].split()) for l in out.splitlines()]
                self.assertEqual(a, {"writable-root-cron"})                 # uid 99999, no groups
                self.assertEqual(b, {"writable-root-cron", "writable-root-path"})

    def test_cron_and_unit_commands(self):
        files = {"script.sh": "#!/bin/sh\n", "tool": "x\n"}
        body = ('printf "%s\\n" "cd / && /usr/bin/php $1/script.sh >> $1/log 2>&1; $1/tool --x=1 < $1/in" '
                '"\\"$1/tool\\" arg" "-$1/script.sh" "/nonexistent/x" | pe_words\n')
        for sh, (out, err) in shell_run(START, END, body, files).items():
            with self.subTest(sh=sh):
                self.assertEqual(err, "")
                names = [p.rsplit("/", 1)[-1] for p in out.split()]
                self.assertIn("script.sh", names)
                self.assertIn("tool", names)
                self.assertNotIn("log", names)       # a redirection target is written, not run


class ParseTest(unittest.TestCase):
    def test_fact(self):
        m = inventory.parse_collector_output(text(["M\tfact.privesc\tsuid-unpackaged nfs-no-root-squash"]))
        self.assertEqual(m["facts"]["privesc"], "suid-unpackaged nfs-no-root-squash")


class PathTest(test_foothold.PathTest):   # the same synthetic host and entry
    def test_writable_root_cron_is_root(self):
        p = self.paths(["U\twww-data\t33\twritable-root-cron"])["syn-fh"]
        self.assertEqual((p["kind"], p["priority"]), ("remote-to-root", "P1"))
        self.assertIn("www-data can change a program or script root's cron runs", p["story"])

    def test_candidates_are_listed_not_proven(self):
        p = self.paths(["U\twww-data\t33\twritable-root-path", "M\tfact.privesc\tsuid-unpackaged"])["syn-fh"]
        self.assertEqual(p["kind"], "remote-entry")
        self.assertEqual([c["what"] for c in p["escalation_candidates"]], ["writable-root-path", "suid-unpackaged"])
        self.assertIn("to root, not proven: www-data can write a directory in root's PATH", p["story"])

    # the base class's own tests are not run again here
    test_no_foothold_facts = test_docker_group_is_root = test_another_users_facts_do_not_count = None
    test_cloud_vm = test_exposure_is_an_entry = test_readable_secrets_are_pivots = None


if __name__ == "__main__":
    unittest.main()
