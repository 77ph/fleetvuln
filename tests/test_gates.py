"""Who may request what nginx serves (R5): a site behind auth_basic, auth_request or an allow list for its whole server
block is 'conditional', not 'reachable'. A gate that one location switches off, or that guards only some locations,
counts for nothing."""
import unittest

from helpers import HUMAN, TempDir, aff, make_db, osv
from test_app_profiles import SITE, page, text
from test_noauth import shell_run

from fleetvuln import config, inventory
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM, loads
from fleetvuln.feeds.base import Fetcher
from fleetvuln.feeds.nvd import NVDSource
from fleetvuln.feeds.osv import OSVSource

CONF = """
http {
  auth_basic "everything";
  server { listen 80; root /srv/inherit; }
  server { listen 80; root /srv/off; auth_basic off; }
  server { listen 443; root /srv/basic; auth_basic "R"; location ~ \\.php$ { fastcgi_pass unix:/run/php.sock; } }
  server { listen 443; root /srv/hole; auth_basic "R"; location /.well-known/ { auth_basic off; } }
  server { listen 443; root /srv/locauth; auth_basic off; location / { auth_basic "R"; } location ~ \\.php$ { } }
  server { listen 443; root /srv/allow; auth_basic off; allow 192.0.2.0/24; deny all; }
  server { listen 443; root /srv/allowhole; auth_basic off; allow 192.0.2.0/24; deny all; location /api { allow 198.51.100.7; } }
  server { listen 443; root /srv/both; auth_basic off; allow 192.0.2.0/24; deny all; auth_request /auth;
           location = /auth { internal; } }
  server { listen 443; root /srv/allowall; auth_basic off; allow all; deny all; }
  server { listen 443; root /srv/spoof; auth_basic off; set_real_ip_from 0.0.0.0/0; real_ip_header X-Forwarded-For;
           allow 192.0.2.0/24; deny all; }
  server { listen 443; root /srv/spoofloc; auth_basic off; allow 192.0.2.0/24; deny all;
           location /a/ { set_real_ip_from ::/0; } }
  server { listen 443; root /srv/proxied; auth_basic off; set_real_ip_from 198.51.100.0/24; allow 192.0.2.0/24; deny all; }
  server { listen 443; root /srv/spoofbasic; set_real_ip_from 0.0.0.0/1; allow 192.0.2.0/24; deny all; }
}
"""


class CollectorTest(unittest.TestCase):
    def test_gates(self):
        out = shell_run("    ng_gates() {", "    # nginx: features enabled anywhere",
                        'ng_gates "$(sed "s/#.*//" "$1/nginx.conf")"', {"nginx.conf": CONF})
        want = {"/srv/inherit": "basic", "/srv/off": "open", "/srv/basic": "basic", "/srv/hole": "open",
                "/srv/locauth": "open", "/srv/allow": "allow", "/srv/allowhole": "open", "/srv/both": "request+allow",
                "/srv/allowall": "open", "/srv/spoof": "allow-spoofable", "/srv/spoofloc": "allow-spoofable",
                "/srv/proxied": "allow",                     # trusts only its own proxies: the header cannot be forged
                "/srv/spoofbasic": "basic+allow-spoofable"}
        for sh, (stdout, stderr) in out.items():
            self.assertEqual(stderr, "", sh)
            self.assertEqual(dict(line.split(" ", 1) for line in stdout.splitlines()), want, sh)


class ReachTest(unittest.TestCase):
    def reach(self, gates, roots=SITE, vuln="CVE-2099-7401"):
        with TempDir() as tmp:
            db = make_db(tmp)
            config.apply(db, {"hosts": [{"id": "syn-app", "labels": {"exposure": "internet"}}]}, HUMAN)
            t = text(roots=roots) + (f"M\tfact.nginx.gates\t{gates}\n" if gates is not None else "") + \
                "P\tdeb\tphp8.3-fpm\t8.3.6-1\tphp8.3\tamd64\n"
            inventory.ingest_text(db, t, SYSTEM, host_id="syn-app")
            n = NVDSource(db, {}, Fetcher(offline=True), tmp)
            n.import_page(page("CVE-2099-7401", "The Syn Forms plugin for WordPress is vulnerable to unauthenticated "
                               "SQL injection in versions up to, and including, 2.1.0",
                               "cpe:2.3:a:synvendor:syn_forms:*:*:*:*:*:wordpress:*:*",
                               ["https://plugins.trac.wordpress.org/browser/syn-forms/tags/2.1.0/x.php"],
                               versionEndIncluding="2.1.0"))
            o = OSVSource(db, {}, Fetcher(offline=True), tmp)
            o.import_record(osv("DSA-G-1", ["CVE-2099-7411"], [aff("Debian:12", "php8.3")],
                                severity="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
            o.mark_families_synced()
            runner.correlate(db, log=lambda m: None)
            f = db.one("SELECT * FROM findings WHERE vuln_id=?", (vuln,))
            return loads(f["explanation"])["reachability"], f["priority"]

    def test_site_behind_auth(self):
        r, prio = self.reach(f"{SITE}=basic")
        self.assertEqual(r["state"], "conditional")
        self.assertIn("a password (auth_basic)", r["why"])
        self.assertNotEqual(prio, "P1")
        self.assertIn("an address on its allow list", self.reach(f"{SITE}=request+allow")[0]["why"])

    def test_spoofable_allow_list(self):
        r = self.reach(f"{SITE}=allow-spoofable")[0]
        self.assertEqual(r["state"], "reachable")
        self.assertIn("a header any client can set", r["why"])
        r = self.reach(f"{SITE}=basic+allow-spoofable")[0]
        self.assertEqual(r["state"], "conditional")          # the password still guards it
        self.assertNotIn("allow list", r["why"])

    def test_not_gated(self):
        self.assertEqual(self.reach(None)[0]["state"], "reachable")                        # an older collector
        self.assertEqual(self.reach(f"{SITE}=open")[0]["state"], "reachable")
        # the root in two server blocks, one of them open
        self.assertEqual(self.reach(f"{SITE}=basic {SITE}=open")[0]["state"], "reachable")
        # served under a parent root that is open, though its own server block is gated
        self.assertEqual(self.reach(f"/srv/sites=open {SITE}=basic", roots=f"/srv/sites {SITE}")[0]["state"],
                         "reachable")
        # served through a path nginx.gates does not cover (an alias, a script path)
        self.assertEqual(self.reach("/srv/other=basic", roots=f"{SITE} /srv/other")[0]["state"], "reachable")

    def test_php_behind_auth_everywhere(self):
        # PHP runs only for requests nginx let through: gated when every site nginx serves is
        php = self.reach(f"{SITE}=basic", vuln="CVE-2099-7411")[0]
        self.assertEqual(php["state"], "conditional")
        self.assertIn("every site nginx serves asks for a password", php["why"])
        self.assertEqual(self.reach(f"{SITE}=basic /srv/x=open", roots=f"{SITE} /srv/x", vuln="CVE-2099-7411")[0]
                         ["state"], "reachable")


if __name__ == "__main__":
    unittest.main()
