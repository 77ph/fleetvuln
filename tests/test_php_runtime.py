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


def _w(path: str, text: str) -> None:
    with open(path, "w") as fh:
        fh.write(text)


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


class IncompleteTest(unittest.TestCase):
    """A configuration read only in part (collector.truncated) is 'not known', never 'no PHP behind it'."""
    def test_truncated_nginx(self):
        f = dict(nginx_upstreams="proxy incomplete", nginx_conf_files="500", nginx_fastcgi="unresolved",
                 collector_truncated="nginx.conf:500/812")
        self.assertIn(reach_state(host([NGINX], **f), pkg("7.0"), NET)[0], COUNTS_AS_REACHABLE)
        f["nginx_upstreams"] = "proxy"   # read whole: no FastCGI, so no PHP
        self.assertEqual(reach_state(host([NGINX], **f), pkg("7.0"), NET)[0], "unreachable")

    def test_truncated_apache(self):
        f = dict(APACHE_BUILD, apache_fastcgi="unresolved", apache_php_modules="unresolved", php_fpm_pools="",
                 php_fpm_masters="", collector_truncated="apache.conf:500/2510")
        self.assertIn(reach_state(host([APACHE], **f), pkg("7.0"), NET)[0], COUNTS_AS_REACHABLE)


class CollectorApacheTest(unittest.TestCase):
    def test_handler_found_past_a_copied_tree(self):
        """A handler in conf-available, enabled by a conf-enabled link, is read; a tree copied into the
        configuration directory (a site backup, thousands of files on the pilot) is not: Apache's own files sit at
        most two levels down, and the copy pushed them past the 500-file limit."""
        import os
        import shutil
        import subprocess
        import tempfile
        col = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "fleetvuln", "collectors", "collect.sh")
        with open(col) as fh:
            src = fh.read()
        part = src[src.index("    px_url() {"):src.index("    # HAProxy: the servers of its backends")]
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, "apache2")
            loc = os.path.join(d, "aa-backup", "app.old", "program", "localization")
            os.makedirs(loc)
            for i in range(10):
                _w(os.path.join(loc, f"l{i}.inc"), "x\n")
            # the copy's own configuration is not Apache's: it is not read
            _w(os.path.join(d, "aa-backup", "app.old", "old.conf"), 
                'SetHandler "proxy:unix:/run/php/old-fpm.sock|fcgi://localhost"\n')
            os.makedirs(os.path.join(d, "conf-available"))
            os.makedirs(os.path.join(d, "conf-enabled"))
            _w(os.path.join(d, "conf-available", "zz-app.conf"), 
                '<FilesMatch \\.php$>\n  SetHandler "proxy:unix:/run/php/php8.3.9-fpm.sock|fcgi://localhost"\n'
                "</FilesMatch>\nLoadModule php7_module /usr/lib/apache2/modules/libphp7.4.so\n")
            os.symlink("../conf-available/zz-app.conf", os.path.join(d, "conf-enabled", "zz-app.conf"))
            body = part.replace("for d in /etc/apache2 /etc/httpd /usr/local/apache2/conf /usr/local/etc/apache24; do",
                                f"for d in {d}; do")
            script = "meta() { printf 'M\\t%s\\t%s\\n' \"$1\" \"$2\"; }\n" + body
            for sh in [s for s in ("dash", "bash", "busybox") if shutil.which(s)] or ["sh"]:
                cmd = [sh, "sh", "-c", script] if sh == "busybox" else [sh, "-c", script]
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                self.assertEqual(r.stderr, "", sh)
                self.assertIn("M\tfact.apache.fastcgi\tunix:/run/php/php8.3.9-fpm.sock\n", r.stdout, sh)
                self.assertIn("M\tfact.apache.php_modules\t7.4\n", r.stdout, sh)
                self.assertNotIn("old-fpm.sock", r.stdout, sh)

    def test_cut_at_the_limit_is_said(self):
        """More configuration files than the limit: a warning, collector.truncated, and 'unresolved' in the facts
        drawn from them, so an empty answer is never read as 'nothing there'."""
        import os
        import shutil
        import subprocess
        import tempfile
        col = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "fleetvuln", "collectors", "collect.sh")
        with open(col) as fh:
            src = fh.read()
        part = src[src.index("    px_url() {"):src.index("    # HAProxy: the servers of its backends")]
        head = src[src.index("warn() {"):src.index("TRUNC=\"\"")]
        trunc = src[src.index("trunc() {"):src.index("}", src.index("trunc() {")) + 1]
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, "apache2")
            os.makedirs(os.path.join(d, "conf-enabled"))
            for i in range(520):
                _w(os.path.join(d, "conf-enabled", f"c{i}.conf"), "# nothing\n")
            body = part.replace("for d in /etc/apache2 /etc/httpd /usr/local/apache2/conf /usr/local/etc/apache24; do",
                                f"for d in {d}; do")
            script = ("meta() { printf 'M\\t%s\\t%s\\n' \"$1\" \"$2\"; }\n" + head + 'TRUNC=""\n' + trunc + "\n"
                      + body + '\n[ -n "$TRUNC" ] && meta fact.collector.truncated "${TRUNC# }"\n')
            for sh in [s for s in ("dash", "bash", "busybox") if shutil.which(s)] or ["sh"]:
                cmd = [sh, "sh", "-c", script] if sh == "busybox" else [sh, "-c", script]
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                self.assertEqual(r.stderr, "", sh)
                self.assertIn("W\tapache.conf at " + d + ": 520 found, only the first 500 read", r.stdout, sh)
                self.assertIn("M\tfact.collector.truncated\tapache.conf:500/520\n", r.stdout, sh)
                self.assertIn("M\tfact.apache.fastcgi\tunresolved\n", r.stdout, sh)


if __name__ == "__main__":
    unittest.main()
