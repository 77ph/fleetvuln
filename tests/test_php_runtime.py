"""PHP is judged by what the web server hands requests to, not by what is installed. A packaged PHP left next to a
php-fpm built from source that answers is not reached; the pools of a source build are read from the configuration
its master runs with ('@PREFIX'); Apache's FastCGI handlers and mod_php are traced like nginx's fastcgi_pass."""
import json
import unittest

import helpers  # noqa: F401  (puts the repository on sys.path)
from fleetvuln.exposure import COUNTS_AS_REACHABLE, reach_state

NET = {"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
NGINX = {"proto": "tcp", "address": "0.0.0.0", "port": 443, "exe": "/usr/sbin/nginx", "process": "nginx",
         "package": "nginx-core"}
APACHE = {"proto": "tcp", "address": "0.0.0.0", "port": 443, "exe": "/usr/sbin/apache2", "process": "apache2",
          "package": "apache2"}
APACHE_LO = dict(APACHE, address="127.0.0.1", port=8088)


def host(listeners, **facts):
    f = {"exposure": {"listeners": listeners, "addresses": ["203.0.113.44"]}}
    f.update({k.replace("_", ".", 1): v for k, v in facts.items()})
    return {"id": "syn-php", "labels": json.dumps({"exposure": "internet"}), "facts": json.dumps(f)}


def pkg(branch):
    return {"name": f"php{branch}-fpm", "source_name": f"php{branch}", "upstream": "php", "class": "package",
            "path": None}


def build(prefix):
    return {"name": "php", "source_name": None, "upstream": "php", "class": "source-build", "path": f"{prefix}/bin/php"}


NGINX_BUILD = dict(nginx_upstreams="fastcgi", nginx_conf_files="3", nginx_fastcgi="unix:/run/php-app.sock",
                   php_fpm_pools="7.1|/run/php/php7.1-fpm.sock|down|www-data @/opt/php-b|/run/php-app.sock|up|app",
                   php_fpm_masters="/opt/php-b/sbin/php-fpm|/opt/php-b/etc/php-fpm.conf")
APACHE_BUILD = dict(apache_conf_dirs="/etc/apache2", apache_proxy="", apache_php_modules="",
                    apache_fastcgi="unix:/run/php/php8.3.9-fpm.sock",
                    php_fpm_pools="@/opt/php8.3.9|/run/php/php8.3.9-fpm.sock|up|www-data",
                    php_fpm_masters="/opt/php8.3.9/sbin/php-fpm|/opt/php8.3.9/etc/php-fpm-app.conf")


class NginxBuildTest(unittest.TestCase):
    def test_package_left_next_to_a_build(self):
        h = host([NGINX], **NGINX_BUILD)
        st, why = reach_state(h, pkg("5"), NET)
        self.assertEqual(st, "unreachable")
        self.assertIn("the php-fpm built in /opt/php-b", why)
        self.assertEqual(reach_state(h, pkg("7.1"), NET)[0], "unreachable")
        self.assertIn(reach_state(h, build("/opt/php-b"), NET)[0], COUNTS_AS_REACHABLE)
        self.assertEqual(reach_state(h, build("/opt/php-a"), NET)[0], "unreachable")   # a build that does not run

    def test_pool_of_the_build_not_read(self):
        """An older collector: the socket maps to no pool, so nothing can be said."""
        f = dict(NGINX_BUILD, php_fpm_pools="7.1|/run/php/php7.1-fpm.sock|down|www-data")
        self.assertIn(reach_state(host([NGINX], **f), pkg("5"), NET)[0], COUNTS_AS_REACHABLE)


class ApacheTest(unittest.TestCase):
    def test_handler_to_a_build(self):
        h = host([APACHE], **APACHE_BUILD)
        st, why = reach_state(h, pkg("7.0"), NET)
        self.assertEqual(st, "unreachable")
        self.assertIn("Apache passes PHP requests only to the php-fpm built in /opt/php8.3.9", why)
        self.assertIn(reach_state(h, build("/opt/php8.3.9"), NET)[0], COUNTS_AS_REACHABLE)

    def test_mod_php(self):
        f = dict(APACHE_BUILD, apache_fastcgi="", apache_php_modules="7.0", php_fpm_pools="", php_fpm_masters="")
        st, why = reach_state(host([APACHE], **f), pkg("7.0"), NET)
        self.assertEqual(st, "reachable")
        self.assertIn("mod_php", why)
        self.assertEqual(reach_state(host([APACHE], **f), pkg("8.1"), NET)[0], "unreachable")
        # libphp7.so names only the major version; libphp.so none
        f["apache_php_modules"] = "7"
        self.assertEqual(reach_state(host([APACHE], **f), pkg("7.4"), NET)[0], "reachable")
        f["apache_php_modules"] = "default"
        self.assertIn(reach_state(host([APACHE], **f), pkg("7.4"), NET)[0], COUNTS_AS_REACHABLE)

    def test_no_php_behind_apache(self):
        f = dict(APACHE_BUILD, apache_fastcgi="", php_fpm_pools="", php_fpm_masters="")
        st, why = reach_state(host([APACHE], **f), pkg("7.0"), NET)
        self.assertEqual(st, "unreachable")
        self.assertIn("no mod_php", why)

    def test_older_collector(self):
        f = {k: v for k, v in APACHE_BUILD.items() if k not in ("apache_fastcgi", "apache_php_modules")}
        self.assertIn(reach_state(host([APACHE], **f), pkg("7.0"), NET)[0], COUNTS_AS_REACHABLE)

    def test_nginx_in_front_of_apache(self):
        """nginx proxies to Apache on loopback, Apache hands PHP to the build: both are traced."""
        f = dict(APACHE_BUILD, nginx_upstreams="proxy", nginx_conf_files="2", nginx_fastcgi="")
        h = host([NGINX, APACHE_LO], **f)
        st, why = reach_state(h, pkg("7.0"), NET)
        self.assertEqual(st, "unreachable")
        self.assertIn("nginx and Apache", why)
        self.assertIn(reach_state(h, build("/opt/php8.3.9"), NET)[0], COUNTS_AS_REACHABLE)


if __name__ == "__main__":
    unittest.main()
