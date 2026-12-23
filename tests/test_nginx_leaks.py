"""S4: what nginx shows anyone without a CVE. A directory listing (autoindex), an open stub_status page, version
control and editor leftovers in what it serves (.svn, .hg, .DS_Store, web.config), and a service without
authentication that listens on loopback only but that nginx forwards requests to."""
import unittest

from helpers import HUMAN, TempDir, make_db
from test_noauth import run, shell_run

from fleetvuln import config
from fleetvuln.db import loads

CONF = """
server { listen 80; root /srv/a; autoindex on; }
server { listen 81; root /srv/b; location /files/ { autoindex on; } location = /status { stub_status; } }
server { listen 82; root /srv/c; location = /status { stub_status; allow 127.0.0.1; deny all; } }
server { listen 8080; location /nginx_status { stub_status on; } }
server { listen 83; root /srv/d; auth_basic "syn"; location /st { stub_status; } }
server { listen 84; root /srv/e; location /x { root /srv/other; autoindex off; } }
"""
NGINX = "S\ttcp\t0.0.0.0\t443\t/usr/sbin/nginx\tnginx\tnginx-core\twww-data"


class CollectorTest(unittest.TestCase):
    def test_listing_and_status_per_server_block(self):
        out = shell_run("    ng_leaks() {", "    # nginx: features enabled anywhere",
                        'ng_leaks "$(sed "s/#.*//" "$1/nginx.conf")"', {"nginx.conf": CONF})
        for sh, (stdout, err) in out.items():
            with self.subTest(sh=sh):
                self.assertEqual(err, "")
                self.assertEqual(sorted(stdout.splitlines()),
                                 ["- status", "/srv/a autoindex", "/srv/b autoindex", "/srv/b status"])


class ReachTest(unittest.TestCase):
    def setUp(self):
        self.tmp = TempDir()
        self.db = make_db(self.tmp.__enter__())
        config.apply(self.db, {"hosts": [{"id": "syn-na"}]}, HUMAN)

    def tearDown(self):
        self.tmp.__exit__(None, None, None)

    def reach(self, f, vuln):
        return loads(f[vuln]["explanation"])["reachability"]

    def test_listing_status_and_leftovers(self):
        f = run(self.db, ["M\tfact.nginx.roots\t/srv/a", "M\tfact.nginx.gates\t/srv/a=open",
                          "A\twebroot-autoindex\toff\t/srv/a\tautoindex-on",
                          "A\twebroot-status\toff\t-\tstub-status-open",
                          "A\twebroot-svn\toff\t/srv/a/.svn\tdotfiles-served",
                          "A\twebroot-webconfig\toff\t/srv/a/web.config\tserved"], [NGINX])
        r = self.reach(f, "FV-EXPOSURE-WEBROOT-AUTOINDEX")
        self.assertEqual(r["state"], "reachable")
        self.assertIn("a directory listing from the server block for /srv/a", r["why"])
        self.assertIn("the stub_status page from a server block", self.reach(f, "FV-EXPOSURE-WEBROOT-STATUS")["why"])
        self.assertEqual(self.reach(f, "FV-EXPOSURE-WEBROOT-SVN")["state"], "reachable")
        self.assertEqual(self.reach(f, "FV-EXPOSURE-WEBROOT-WEBCONFIG")["state"], "reachable")

    def test_loopback_admin_published_by_proxy_pass(self):
        grafana = ["A\tgrafana\toff\t/usr/sbin/grafana-server\tanonymous-access",
                   "S\ttcp\t127.0.0.1\t3000\t/usr/sbin/grafana-server\tgrafana\tgrafana\tgrafana"]
        alone = self.reach(run(self.db, grafana, [NGINX]), "FV-EXPOSURE-GRAFANA")
        self.assertEqual(alone["state"], "unreachable")
        r = self.reach(run(self.db, grafana + ["M\tfact.nginx.proxy\t127.0.0.1:3000"], [NGINX]), "FV-EXPOSURE-GRAFANA")
        self.assertEqual(r["state"], "reachable")
        self.assertIn("nginx on the host forwards requests to it (127.0.0.1:3000)", r["why"])
        r = self.reach(run(self.db, grafana + ["M\tfact.nginx.proxy\tlocalhost:3000", "M\tfact.nginx.roots\t/srv/a",
                                               "M\tfact.nginx.gates\t/srv/a=basic"], [NGINX]), "FV-EXPOSURE-GRAFANA")
        self.assertEqual(r["state"], "conditional")       # every site asks for a password first
        r = self.reach(run(self.db, grafana + ["M\tfact.nginx.proxy\t127.0.0.1:9090"], [NGINX]), "FV-EXPOSURE-GRAFANA")
        self.assertEqual(r["state"], "unreachable")       # it forwards elsewhere


if __name__ == "__main__":
    unittest.main()
