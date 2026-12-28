"""Which files nginx hands out as themselves (ng_route): a file in a served directory whose URL nginx answers with a
return, a deny or another root is not exposed; nginx's own location choice decides."""
import unittest

from test_noauth import shell_run

CONF = """
http {
  server {
    root /srv/a;
    location = /robots.txt { return 200 "x"; }
    location /failover.html { return 200 "up"; }
    location ^~ /.well-known/ { root /srv/site/; }
    location ~ /\\.(?!well-known) { deny all; }
    location ~* \\.(bak|orig)$ { deny all; }
    location ~* ^.+\\.(?:sql)$ { return 403; }
    location /app { root /srv/a/static; }
    location /u/ { alias /srv/uploads/; }
    location /int/ { internal; }
    location /api/ { proxy_pass http://127.0.0.1:8080; }
    location /custom { allow all; auth_basic "R"; root /srv/a; }
    location ~* ^.*wp\\-.+$ { return 444; }
    location / { try_files $uri $uri/ /index.html; }
  }
  server {
    root /srv/b;
    location ~* \\.(?i)tmp$ { deny all; }
  }
  server { root /srv/c; }
}
"""
FILES = [  # kind, path, dot rule of the server blocks, expected state and word
    ("backup", "/srv/a/failover.html.static-2017.bak", "open", "on refused-by-location"),   # the prefix location returns
    ("backup", "/srv/a/dist/index.html.bak", "open", "on refused-by-location"),             # a regex denies .bak
    ("dump", "/srv/a/m.sql", "open", "on refused-by-location"),                             # returns 403
    ("webconfig", "/srv/a/web.config", "open", "off served gate-open"),                     # try_files hands it out
    ("archive", "/srv/a/site.zip", "open", "off served gate-open"),
    # the password of the location that serves it counts, not the open 'location /' over the same directory
    ("archive", "/srv/a/custom/x.zip", "open", "off served gate-basic"),
    ("backup", "/srv/a/wp-config.php.save", "open", "on refused-by-location"),  # \- is a plain dash
    ("backup", "/srv/a/app/old.save", "open", "on refused-by-location"),   # /app is served from another root
    ("backup", "/srv/a/static/app/old.save", "open", "off served gate-open"),  # ... this one
    ("archive", "/srv/uploads/x.zip", "open", "off served gate-open"),       # through the alias
    ("archive", "/srv/a/int/x.zip", "open", "on refused-by-location"),      # internal
    ("archive", "/srv/a/api/x.zip", "open", "on refused-by-location"),      # proxied
    ("env", "/srv/a/.env", "deny", "on dotfiles-denied"),
    ("env", "/srv/a/sub/.env", "open", "unknown location-unreadable"),      # matches what is left of the lookahead
    ("archive", "/srv/site/.well-known/x.zip", "open", "off served gate-open"),  # ^~ stops before the regexes
    ("archive", "/srv/b/x.zip", "open", "unknown location-unreadable"),     # (?i) cannot be read
    ("archive", "/srv/c/x.zip", "open", "off served gate-open"),                      # no location: the server block serves
    ("archive", "/srv/elsewhere/x.zip", "open", "off served"),              # not mapped: judged as before
]


class RouteTest(unittest.TestCase):
    def test_route(self):
        files = "".join(f"F {k} {p} {d}\\n" for k, p, d, _ in FILES)
        body = ('{ ng_served "$(sed "s/#.*//" "$1/nginx.conf")" /usr/share/nginx route | '
                "awk '{ $2 = \"1.\" $2; print }'; " f"printf '{files}'; }} | ng_route")
        out = shell_run("    ng_served() {", "    # what a server block shows anyone:", body, {"nginx.conf": CONF})
        want = {p: f"{k} {v}" for k, p, _, v in FILES}
        for sh, (stdout, stderr) in out.items():
            self.assertEqual(stderr, "", sh)
            got = {}
            for line in stdout.splitlines():   # KIND STATE PATH WHY...
                w = line.split(" ")
                got[w[2]] = " ".join(w[:2] + w[3:])
            for p, v in want.items():
                self.assertEqual(got.get(p), v, f"{sh}: {p}")


class GateTest(unittest.TestCase):
    """The gate of the location that serves a file decides, not an open 'location /' over the same directory."""
    def tearDown(self):
        self.tmp.__exit__(None, None, None)

    def setUp(self):
        from helpers import HUMAN, TempDir, make_db
        from fleetvuln import config
        self.tmp = TempDir()
        self.db = make_db(self.tmp.__enter__())
        config.apply(self.db, {"hosts": [{"id": "syn-gate", "labels": {"exposure": "internet"}}]}, HUMAN)

    def state(self, why, gates="/srv/a=open /srv/a/custom=basic"):
        from test_noauth import run
        from fleetvuln.db import loads
        f = run(self.db, ["M\tfact.nginx.roots\t/srv/a /srv/a/custom", f"M\tfact.nginx.gates\t{gates}",
                          f"A\twebroot-archive\toff\t/srv/a/custom/x.zip\t{why}"], [NGINX])
        return loads(f["FV-EXPOSURE-WEBROOT-ARCHIVE"]["explanation"])["reachability"]

    def test_location_gate(self):
        r = self.state("served gate-basic")
        self.assertEqual(r["state"], "conditional")
        self.assertIn("a password (auth_basic)", r["why"])
        self.assertEqual(self.state("served gate-open", gates="/srv/a=basic")["state"], "reachable")
        r = self.state("served gate-allow-spoofable")
        self.assertEqual(r["state"], "reachable")
        self.assertIn("a header any client can set", r["why"])
        self.assertEqual(self.state("served gate-basic gate-allow-spoofable")["state"], "conditional")
        # an older collector: judged from the directories, and the open root over it wins
        self.assertEqual(self.state("served")["state"], "reachable")


NGINX = "S\ttcp\t0.0.0.0\t443\t/usr/sbin/nginx\tnginx\tnginx-core\twww-data"

if __name__ == "__main__":
    unittest.main()
