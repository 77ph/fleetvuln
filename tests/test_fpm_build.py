"""PHP built from source: reachable through nginx only when a running php-fpm master is from its prefix (#117)."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

import helpers  # noqa: F401  (puts the repository on sys.path)
from fleetvuln.exposure import COUNTS_AS_REACHABLE, _build_prefix, reach_state

NET = {"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
NGINX = {"proto": "tcp", "address": "0.0.0.0", "port": 443, "exe": "/usr/sbin/nginx", "process": "nginx",
         "package": "nginx-core"}
COLLECTOR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "fleetvuln", "collectors", "collect.sh")


def host(masters=None):
    f = {"exposure": {"listeners": [NGINX], "addresses": ["203.0.113.43"]},
         "nginx.upstreams": "fastcgi", "nginx.conf_files": "1", "nginx.fastcgi": "unix:/run/php/app.sock"}
    if masters is not None:
        f["php.fpm_masters"] = masters
    return {"id": "syn-fpm", "labels": json.dumps({"exposure": "internet"}), "facts": json.dumps(f)}


def build(prefix):
    return {"name": "php", "source_name": None, "upstream": "php", "class": "source-build",
            "path": f"{prefix}/bin/php"}


class FpmBuildTest(unittest.TestCase):
    def test_prefix(self):
        self.assertEqual(_build_prefix("/opt/php-a/bin/php"), "/opt/php-a")
        self.assertEqual(_build_prefix("/opt/php-b/sbin/php-fpm"), "/opt/php-b")
        self.assertEqual(_build_prefix("/opt/php-b/etc/php-fpm.conf"), "/opt/php-b")
        self.assertEqual(_build_prefix("/usr/local/bin/php"), "/usr/local")
        self.assertIsNone(_build_prefix("/etc/php-fpm.conf"))
        self.assertIsNone(_build_prefix(""))

    def test_stale_build(self):
        h = host("/opt/php-b/sbin/php-fpm|/opt/php-b/etc/php-fpm.conf")
        st, why = reach_state(h, build("/opt/php-a"), NET)
        self.assertEqual(st, "unreachable")
        self.assertIn("/opt/php-a", why)
        self.assertIn("/opt/php-b", why)
        self.assertIn(reach_state(h, build("/opt/php-b"), NET)[0], COUNTS_AS_REACHABLE)

    def test_without_root(self):
        """No exe without root: the configuration path in the command line names the build."""
        h = host("-|/opt/php-b/etc/php-fpm.conf")
        self.assertEqual(reach_state(h, build("/opt/php-a"), NET)[0], "unreachable")
        self.assertIn(reach_state(h, build("/opt/php-b"), NET)[0], COUNTS_AS_REACHABLE)

    def test_cannot_say(self):
        """A master whose build is not visible, or no masters reported: nothing changes."""
        for masters in (None, "-|-", "-|/etc/php-fpm.conf", "/opt/php-b/sbin/php-fpm|- -|-"):
            self.assertIn(reach_state(host(masters), build("/opt/php-a"), NET)[0], COUNTS_AS_REACHABLE, masters)
        # a distribution php-fpm answers: the source build does not
        self.assertEqual(reach_state(host("/usr/sbin/php-fpm8.3|/etc/php/8.3/fpm/php-fpm.conf"),
                                     build("/opt/php-a"), NET)[0], "unreachable")

    def test_packages_unchanged(self):
        pkg = {"name": "php8.3-fpm", "source_name": "php8.3", "upstream": "php", "class": "package", "path": None}
        h = host("/opt/php-b/sbin/php-fpm|/opt/php-b/etc/php-fpm.conf")
        self.assertIn(reach_state(h, pkg, NET)[0], COUNTS_AS_REACHABLE)


class CollectorMastersTest(unittest.TestCase):
    def test_masters_read_from_proc(self):
        """The collector names a running php-fpm master by its command line (a stand-in process)."""
        sh = shutil.which("dash") or shutil.which("sh")
        if not sh or not os.path.isdir("/proc/self"):
            self.skipTest("needs a POSIX shell and /proc")
        src = open(COLLECTOR).read()
        start = src.index('    FPMM=""')
        end = src.index("    # what a foothold in a PHP pool gets")
        with tempfile.TemporaryDirectory() as tmp:
            fake = os.path.join(tmp, "php-fpm")
            shutil.copy(shutil.which("sleep"), fake)
            p = subprocess.Popen([fake, "30"], executable=fake)
            try:
                script = os.path.join(tmp, "m.sh")
                with open(script, "w") as fh:
                    fh.write(src[src.index("say() {"):src.index("# everything below writes to stdout")] +
                             'meta() { printf "%s=%s\\n" "$1" "$2"; }\n{\n' + src[start:end] + "\n} 3>&1\n")
                # the real master rewrites its command line; a stand-in cannot, so only comm is checked here
                out = subprocess.run([sh, script], capture_output=True, text=True, timeout=60)
            finally:
                p.kill()
                p.wait()
        self.assertEqual(out.stderr, "")
        self.assertNotIn(fake, out.stdout)   # no 'master process' in its command line: not a master


if __name__ == "__main__":
    unittest.main()
