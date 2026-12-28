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
    ("webconfig", "/srv/a/web.config", "open", "off served"),                               # try_files hands it out
    ("archive", "/srv/a/site.zip", "open", "off served"),
    ("backup", "/srv/a/app/old.save", "open", "on refused-by-location"),   # /app is served from another root
    ("backup", "/srv/a/static/app/old.save", "open", "off served"),         # ... this one
    ("archive", "/srv/uploads/x.zip", "open", "off served"),                # through the alias
    ("archive", "/srv/a/int/x.zip", "open", "on refused-by-location"),      # internal
    ("archive", "/srv/a/api/x.zip", "open", "on refused-by-location"),      # proxied
    ("env", "/srv/a/.env", "deny", "on dotfiles-denied"),
    ("env", "/srv/a/sub/.env", "open", "unknown location-unreadable"),      # matches what is left of the lookahead
    ("archive", "/srv/site/.well-known/x.zip", "open", "off served"),       # ^~ stops before the regexes
    ("archive", "/srv/b/x.zip", "open", "unknown location-unreadable"),     # (?i) cannot be read
    ("archive", "/srv/c/x.zip", "open", "off served"),                      # no location: the server block serves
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
            got = {line.rsplit(" ", 1)[1]: line.rsplit(" ", 1)[0] for line in stdout.splitlines()}
            for p, v in want.items():
                self.assertEqual(got.get(p), v, f"{sh}: {p}")


if __name__ == "__main__":
    unittest.main()
