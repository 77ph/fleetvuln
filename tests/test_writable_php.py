"""S6: a directory nginx serves that the PHP pool's user can write, where nginx runs .php files: a file put there runs
as code. Reported per directory (the highest ones), conditional on a way to write it, and never an entry by itself."""
import os
import shutil
import subprocess
import unittest

from helpers import HUMAN, TempDir, make_db
from test_noauth import run

from fleetvuln import attack_paths, config
from fleetvuln.db import loads

COL = os.path.join(os.path.dirname(__file__), "..", "fleetvuln", "collectors", "collect.sh")


def block() -> str:
    with open(COL) as f:
        src = f.read()
    a = src.index('    case " ${NGUP:-} " in *" fastcgi "*) wp=1')
    b = src.index("    fi\nfi", a) + len("    fi\n")
    # with the collector's helpers (meta, warn, cap) and fd 3 open, as the collector runs it
    helpers_src = src[src.index("say() {"):src.index("# everything below writes to stdout")]
    return helpers_src + "{\n" + src[a:b] + "} 3>&1\n"


class CollectorTest(unittest.TestCase):
    def test_highest_writable_dirs_where_php_runs(self):
        shells = [s.split() for s in ("dash", "bash", "busybox sh") if shutil.which(s.split()[0])] or [["sh"]]
        with TempDir() as tmp:
            r = os.path.join(tmp, "site")
            for d, mode in (("", 0o755), ("wp-content", 0o755), ("wp-content/uploads", 0o777), ("cache", 0o777),
                            ("cache/sub", 0o777), ("static", 0o755), ("a", 0o755), ("a/b", 0o755), ("a/b/c", 0o755),
                            ("a/b/c/d", 0o755), ("a/b/c/d/e", 0o777)):
                os.makedirs(os.path.join(r, d), exist_ok=True)
                os.chmod(os.path.join(r, d), mode)
            os.chmod(tmp, 0o755)
            env = dict(os.environ, R=r)
            # a second root with the same writable layout is served only as static files: no location hands it to PHP
            s = os.path.join(tmp, "static-site")
            os.makedirs(os.path.join(s, "cache"))
            os.chmod(s, 0o755)
            os.chmod(os.path.join(s, "cache"), 0o777)
            script = ('FPM="8.2|/run/php/syn.sock|up|nobody"; NGUP=" fastcgi"; NGSERVED="$R $S"\n'
                      'NGPHPEXEC="\n$R\t\\.php$"\n'
                      'NGPHPDENY="\n/wp-content/uploads/.*\\.php$\n^/static/"\n' + block())
            env["S"] = s
            for sh in shells:
                p = subprocess.run(sh + ["-c", script], capture_output=True, text=True, timeout=60, env=env)
                with self.subTest(sh=sh[0]):
                    self.assertEqual(p.stderr, "")
                    # uploads: refused by a location; cache/sub: under cache; a/b/c/d/e: deeper than four levels
                    self.assertEqual(p.stdout, f"A\twebroot-writable-php\toff\t{r}/cache\tphp-user-writable php-executed\n")


class PhpLocationTest(unittest.TestCase):
    """ng_phpexec: the roots of the locations that hand requests to PHP, per server block."""
    CONF = """http {
  server { listen 443; server_name static.example.internal; root /srv/static; index index.html;
    location / { try_files $uri $uri/ =404; } }
  server { listen 443; server_name wp.example.internal; root /srv/wp;
    location / { try_files $uri $uri/ /index.php?$args; }
    location ~ \\.php$ { include fastcgi_params; fastcgi_pass unix:/run/php/php8.2-fpm.sock; }
    location /app/ { root /srv/app; location ~ \\.php$ { if ($x) { fastcgi_pass 127.0.0.1:9000; } } }
    location = /status.php { fastcgi_pass 127.0.0.1:9000; }
    location /legacy/ { alias /srv/legacy/; fastcgi_pass 127.0.0.1:9000; }
  }
}
location ~ \\.php$ { fastcgi_pass 127.0.0.1:9001; }
"""

    def test_only_php_locations_count(self):
        with open(COL) as f:
            src = f.read()
        fn = src[src.index("    ng_phpexec() {"):src.index("    # nginx: features enabled")]
        shells = [s.split() for s in ("dash", "bash", "busybox sh") if shutil.which(s.split()[0])] or [["sh"]]
        for sh in shells:
            p = subprocess.run(sh + ["-c", fn + 'ng_phpexec "$CONF" /etc/nginx'], capture_output=True, text=True,
                               timeout=60, env=dict(os.environ, CONF=self.CONF))
            with self.subTest(sh=sh[0]):
                self.assertEqual(p.stderr, "")
                # the static server block hands nothing to PHP; a location in a snippet has no known root
                self.assertEqual(p.stdout.splitlines(), ["/srv/wp\t\\.php$", "/srv/app\t^/app/.*\\.php$",
                                                         "/srv/wp\t^/status[.]php$", "/srv/legacy\t.",
                                                         "variable\t\\.php$"])


class ReachTest(unittest.TestCase):
    NGINX = "S\ttcp\t0.0.0.0\t443\t/usr/sbin/nginx\tnginx\tnginx-core\twww-data"

    def setUp(self):
        self.tmp = TempDir()
        self.db = make_db(self.tmp.__enter__())
        config.apply(self.db, {"hosts": [{"id": "syn-na"}]}, HUMAN)

    def tearDown(self):
        self.tmp.__exit__(None, None, None)

    def test_conditional_and_not_an_entry(self):
        f = run(self.db, ["M\tfact.nginx.roots\t/srv/wp", "M\tfact.nginx.gates\t/srv/wp=open",
                          "A\twebroot-writable-php\toff\t/srv/wp/wp-content/cache\tphp-user-writable php-executed"],
                [self.NGINX])
        r = loads(f["FV-EXPOSURE-WEBROOT-WRITABLE-PHP"]["explanation"])["reachability"]
        self.assertEqual(r["state"], "conditional")
        self.assertIn("reached only with a way to put a file there", r["why"])
        self.assertEqual(attack_paths.find(self.db), [])     # not a way in by itself


if __name__ == "__main__":
    unittest.main()
