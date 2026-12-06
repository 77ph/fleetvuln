"""PHP behind nginx is reachable only on the branch nginx hands requests to (fastcgi_pass -> php-fpm pool)."""
import json
import unittest

import helpers  # noqa: F401  (puts the repository on sys.path)

from fleetvuln.exposure import reachable

NET = {"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
NGINX_443 = {"proto": "tcp", "address": "0.0.0.0", "port": 443, "exe": "/usr/sbin/nginx", "process": "nginx",
             "package": "nginx-core"}


def host(facts, listeners=(NGINX_443,), label="internet"):
    f = {"exposure": {"listeners": list(listeners), "addresses": ["203.0.113.40"]}, "nginx.conf_files": "20"}
    f.update(facts)
    return {"id": "syn-fcgi", "labels": json.dumps({"exposure": label}), "facts": json.dumps(f)}


def comp(name, source):
    return {"name": name, "source_name": source, "upstream": source, "class": "package", "path": None}


FRONT_AB = {"nginx.upstreams": "fastcgi proxy", "nginx.fastcgi": "unix:/run/php/php8.3-fpm.sock",
            "php.fpm_pools": "8.3|/run/php/php8.3-fpm.sock|up 7.4|/run/php/php7.4-fpm.sock|down"}
FRONT_C = {"nginx.upstreams": "proxy"}


class FastCGIWiringTest(unittest.TestCase):
    def test_fronted_branch_only(self):
        h = host(FRONT_AB)
        ok, why = reachable(h, comp("php8.3-fpm", "php8.3"), NET)
        self.assertTrue(ok)
        self.assertIn("passes PHP requests to this branch", why)
        self.assertTrue(reachable(h, comp("php8.3-gd", "php8.3"), NET)[0])        # an extension of that branch
        ok, why = reachable(h, comp("php7.4-fpm", "php7.4"), NET)
        self.assertFalse(ok)
        self.assertIn("only to PHP 8.3", why)
        self.assertFalse(reachable(h, comp("php8.1-common", "php8.1"), NET)[0])   # a vendor branch, not fronted
        self.assertFalse(reachable(h, comp("php8.3-cli", "php8.3"), NET)[0])      # the CLI is not served

    def test_wired_but_down(self):
        """nginx is configured to pass to a pool that is not running: not reachable while it is down, and the note
        says what would change that."""
        h = host({"nginx.upstreams": "fastcgi",
                  "nginx.fastcgi": "unix:/run/php/php8.3-fpm.sock unix:/run/php/php8.1-fpm.sock",
                  "php.fpm_pools": "8.3|/run/php/php8.3-fpm.sock|up 8.1|/run/php/php8.1-fpm.sock|down"})
        ok, why = reachable(h, comp("php8.1-fpm", "php8.1"), NET)
        self.assertFalse(ok)
        self.assertIn("php8.1-fpm.sock", why)
        self.assertIn("not running", why)
        up = dict(h, facts=h["facts"].replace("php8.1-fpm.sock|down", "php8.1-fpm.sock|up"))
        self.assertTrue(reachable(up, comp("php8.1-fpm", "php8.1"), NET)[0])     # started: reachable again
        ok, why = reachable(h, comp("php8.3-fpm", "php8.3"), NET)
        self.assertTrue(ok)
        self.assertNotIn("not running", why)
        self.assertNotIn("php8.1", why)

    def test_target_spelling(self):
        """Targets that do not string-match a pool line still map: /var/run is /run, a socket that names its branch,
        the distribution's default socket when one pool is up. Every other branch is then not reached."""
        pools = "8.3|/run/php/php8.3-fpm.sock|up 7.4|/run/php/php7.4-fpm.sock|down 8.2|/run/php/php8.2-fpm.sock|down"
        for target in ("unix:/var/run/php/php8.3-fpm.sock", "unix:/run/php/php-fpm.sock",
                       "unix:/run/php/php8.3-fpm.sock unix:/var/run/php/php8.1-fpm.sock"):
            h = host({"nginx.upstreams": "fastcgi", "nginx.fastcgi": target, "php.fpm_pools": pools})
            self.assertTrue(reachable(h, comp("php8.3-fpm", "php8.3"), NET)[0], target)
            for other in ("7.4", "8.2"):
                ok, why = reachable(h, comp(f"php{other}-fpm", f"php{other}"), NET)
                self.assertFalse(ok, (target, other))
                self.assertIn("only to PHP", why)
        h = host({"nginx.upstreams": "fastcgi", "php.fpm_pools": pools,
                  "nginx.fastcgi": "unix:/run/php/php8.3-fpm.sock unix:/var/run/php/php8.1-fpm.sock"})
        self.assertTrue(reachable(h, comp("php8.1-common", "php8.1"), NET)[0])  # named by its socket
        # the default socket with two pools up: cannot tell which, so nothing becomes unreachable
        two_up = pools.replace("7.4|/run/php/php7.4-fpm.sock|down", "7.4|/run/php/php7.4-fpm.sock|up")
        h = host({"nginx.upstreams": "fastcgi", "nginx.fastcgi": "unix:/run/php/php-fpm.sock",
                  "php.fpm_pools": two_up})
        self.assertTrue(reachable(h, comp("php8.2-fpm", "php8.2"), NET)[0])

    def test_tcp_pool_and_upstream(self):
        h = host({"nginx.upstreams": "fastcgi", "nginx.fastcgi": "127.0.0.1:9000",
                  "php.fpm_pools": "8.2|9000|up 7.4|/run/php/php7.4-fpm.sock|up"})
        self.assertTrue(reachable(h, comp("php8.2-fpm", "php8.2"), NET)[0])
        self.assertFalse(reachable(h, comp("php7.4-fpm", "php7.4"), NET)[0])

    def test_reverse_proxy_runs_no_php(self):
        ok, why = reachable(host(FRONT_C), comp("php8.3-fpm", "php8.3"), NET)
        self.assertFalse(ok)
        self.assertIn("no PHP runs behind it", why)

    def test_unknown_stays_reachable(self):
        unresolved = dict(FRONT_AB, **{"nginx.fastcgi": "unix:/run/php/php8.3-fpm.sock unresolved"})
        self.assertTrue(reachable(host(unresolved), comp("php7.4-fpm", "php7.4"), NET)[0])
        old = {"nginx.conf_files": "20"}  # an older collector: no wiring facts
        self.assertTrue(reachable(host(old), comp("php7.4-fpm", "php7.4"), NET)[0])
        apache = dict(NGINX_443, port=8443, exe="/usr/sbin/apache2", process="apache2", package="apache2")
        self.assertTrue(reachable(host(FRONT_C, (NGINX_443, apache)), comp("php7.4-fpm", "php7.4"), NET)[0])
        # not PHP: the wiring does not matter
        self.assertTrue(reachable(host(FRONT_C), comp("libssl3", "openssl"), NET)[0])


if __name__ == "__main__":
    unittest.main()
