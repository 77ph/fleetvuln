"""A list the collector cut at a limit is said so and never read as complete (owner's rule): the collector warns and
records collector.truncated.SCOPE; the server does not conclude 'not there' from a cut list."""
import json
import os
import shutil
import subprocess
import unittest

import helpers  # noqa: F401  (puts the repository on sys.path)
from fleetvuln.exposure import COUNTS_AS_REACHABLE, reach_state

NET = {"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
COL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "fleetvuln", "collectors", "collect.sh")
NGINX = {"proto": "tcp", "address": "0.0.0.0", "port": 443, "exe": "/usr/sbin/nginx", "process": "nginx",
         "package": "nginx-core"}
SSHD = {"proto": "tcp", "address": "0.0.0.0", "port": 22, "exe": "/usr/sbin/sshd", "process": "sshd",
        "package": "openssh-server"}


def host(listeners, facts):
    f = {"exposure": {"listeners": listeners, "addresses": ["203.0.113.45"]}}
    f.update(facts)
    return {"id": "syn-cut", "labels": json.dumps({"exposure": "internet"}), "facts": json.dumps(f)}


def comp(name, source=None):
    return {"name": name, "source_name": source or name, "upstream": source or name, "class": "package", "path": None}


def helpers_src() -> str:
    with open(COL) as fh:
        src = fh.read()
    return src[src.index("say() {"):src.index("# everything below writes to stdout")]


def shells():
    return [s for s in ("dash", "bash", "busybox") if shutil.which(s)] or ["sh"]


def run(sh: str, script: str) -> subprocess.CompletedProcess:
    cmd = [sh, "sh", "-c", script] if sh == "busybox" else [sh, "-c", script]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=60)


class CapTest(unittest.TestCase):
    def test_cut_is_said_after_the_list(self):
        script = helpers_src() + "{ seq 5 | cap 3 t.a; x=$(seq 9 | cap 4 t.b | tr '\\n' ,); echo \"x=$x\"; } 3>&1\n"
        for sh in shells():
            r = run(sh, script)
            self.assertEqual(r.stderr, "", sh)
            self.assertEqual(r.stdout.splitlines()[:3], ["1", "2", "3"], sh)
            self.assertIn("W\tt.a: more than 3 found, only the first 3 kept", r.stdout, sh)
            self.assertIn("M\tfact.collector.truncated.t.a\t3/more\n", r.stdout, sh)
            # inside $(...) the record still reaches the collector's output, not the captured list
            self.assertIn("M\tfact.collector.truncated.t.b\t4/more\n", r.stdout, sh)
            self.assertIn("x=1,2,3,4,\n", r.stdout, sh)

    def test_within_the_limit_says_nothing(self):
        script = helpers_src() + "{ seq 3 | cap 3 t.a; printf '' | cap 3 t.b; } 3>&1\n"
        for sh in shells():
            r = run(sh, script)
            self.assertEqual((r.stdout, r.stderr), ("1\n2\n3\n", ""), sh)

    def test_stops_its_writer(self):
        """As head does: an endless writer is stopped at the limit, not read to the end."""
        script = helpers_src() + "{ yes | cap 2 t.y; } 3>&1\n"
        for sh in shells():
            r = run(sh, script)
            self.assertIn("M\tfact.collector.truncated.t.y\t2/more\n", r.stdout, sh)

    def test_without_fd3_goes_to_stderr(self):
        script = helpers_src() + "seq 5 | cap 3 t.e; echo after\n"
        for sh in shells():
            r = run(sh, script)
            self.assertEqual(r.stdout, "1\n2\n3\nafter\n", sh)
            self.assertIn("t.e: more than 3 found", r.stderr, sh)

    def test_no_list_cut_silently(self):
        """Every list the collector cuts goes through cap or trunc; head is left only for 'the first match'."""
        with open(COL) as fh:
            src = fh.read()
        import re
        # 1: the first match; 3, 6, 60: a peek at a file or a program's output; 500/100: trunc's own cut
        left = {n for n in re.findall(r"head -n ([0-9]+|\"\$\{2:-1\}\")", src)}
        self.assertLessEqual(left, {"1", "3", "6", "60", "500", "100", '"${2:-1}"'}, left)


class UnreadableConfigTest(unittest.TestCase):
    def test_apache_file_not_readable(self):
        """A configuration file this user cannot read is said so and leaves PHP and proxy targets unresolved."""
        if os.geteuid() == 0:
            self.skipTest("root reads every file")
        import tempfile
        with open(COL) as fh:
            src = fh.read()
        part = src[src.index("    px_url() {"):src.index("    # HAProxy: the servers of its backends")]
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, "apache2")
            os.makedirs(os.path.join(d, "conf-enabled"))
            with open(os.path.join(d, "apache2.conf"), "w") as fh:
                fh.write("Listen 80\n")
            secret = os.path.join(d, "conf-enabled", "php.conf")
            with open(secret, "w") as fh:
                fh.write('<FilesMatch "\\.php$">\nSetHandler "proxy:unix:/run/php/x.sock|fcgi://localhost"\n</FilesMatch>\n')
            os.chmod(secret, 0)
            try:
                body = part.replace("for d in /etc/apache2 /etc/httpd /usr/local/apache2/conf /usr/local/etc/apache24; do",
                                    f"for d in {d}; do")
                script = helpers_src() + "{\n" + body + "\n} 3>&1\n"
                for sh in shells():
                    r = run(sh, script)
                    self.assertEqual(r.stderr, "", sh)
                    self.assertIn("W\tapache.conf: 1 configuration files or directories under " + d, r.stdout, sh)
                    self.assertIn("M\tfact.collector.failed.apache.conf\t1 configuration files", r.stdout, sh)
                    self.assertIn("M\tfact.apache.fastcgi\tunresolved\n", r.stdout, sh)
            finally:
                os.chmod(secret, 0o644)


class ServerTest(unittest.TestCase):
    def test_listeners_not_read(self):
        h = host([], {"collector.failed.listeners": "neither ss nor /proc/net/tcp could be read"})
        st, why = reach_state(h, comp("openssh-server", "openssh"), NET)
        self.assertEqual(st, "unverified")
        self.assertIn("could not read listeners", why)

    def test_kernel_module_unknown(self):
        """No module tree for the running kernel: a flaw in an unloaded module is not 'cannot load'."""
        kern = {"name": "linux-image-6.1.0-9-amd64", "source_name": "linux", "upstream": "linux", "class": "kernel",
                "path": None}
        v = dict(NET, summary="In the Linux kernel, the following vulnerability has been resolved: sctp: fix a use-after-free in sctp_sendmsg")
        absent = host([SSHD], {"kmod.sctp": "absent"})
        self.assertEqual(reach_state(absent, kern, v)[0], "unreachable")
        unk = host([SSHD], {"kmod.sctp": "unknown", "collector.failed.kmod": "no module files"})
        self.assertNotEqual(reach_state(unk, kern, v)[0], "unreachable")

    def test_cut_listeners_prove_no_absence(self):
        h = host([NGINX], {"collector.truncated.listeners": "300/more"})
        st, why = reach_state(h, comp("openssh-server", "openssh"), NET)
        self.assertEqual(st, "unverified")
        self.assertIn("first 300 entries of listeners", why)
        # a complete list: not listening is not reached
        self.assertEqual(reach_state(host([NGINX], {}), comp("openssh-server", "openssh"), NET)[0], "unreachable")

    def test_cut_listeners_and_none_public(self):
        h = host([], {"collector.truncated.listeners": "300/more"})
        self.assertIn(reach_state(h, comp("openssh-server", "openssh"), NET)[0], COUNTS_AS_REACHABLE)

    def test_listening_still_reachable(self):
        h = host([SSHD], {"collector.truncated.listeners": "300/more"})
        self.assertEqual(reach_state(h, comp("openssh-server", "openssh"), NET)[0], "reachable")

    def test_cut_fpm_pools_leave_php_unjudged(self):
        f = {"nginx.upstreams": "fastcgi", "nginx.conf_files": "3", "nginx.fastcgi": "unix:/run/php-app.sock",
             "php.fpm_pools": "@/opt/php-b|/run/php-app.sock|up|app"}
        php = {"name": "php7.0-fpm", "source_name": "php7.0", "upstream": "php", "class": "package", "path": None}
        self.assertEqual(reach_state(host([NGINX], f), php, NET)[0], "unreachable")
        f["collector.truncated.php.fpm_pools"] = "50/more"
        self.assertIn(reach_state(host([NGINX], f), php, NET)[0], COUNTS_AS_REACHABLE)


if __name__ == "__main__":
    unittest.main()
