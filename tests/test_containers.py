"""Running containers: each one's own OS and packages, and how the attacker reaches it from the host's side."""
import unittest

from helpers import HUMAN, TempDir, aff, make_db, osv

from fleetvuln import config, inventory
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM, loads
from fleetvuln.exposure import container_routes
from fleetvuln.feeds.base import Fetcher
from fleetvuln.feeds.osv import OSVSource

NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def text(host_web=True, db_net="syn-net", proxy=None):
    lines = ["#fleetvuln-inventory 1", "M\thostname\tsyn-dock", "M\tmachine_id\tmid-syn-dock",
             "M\tos.id\tdebian", "M\tos.version_id\t12", "M\taddresses\t203.0.113.61", "M\tkernel.release\t6.1.0-18-amd64",
             "P\tdeb\tdocker.io\t20.10.24+dfsg1-1\tdocker.io\tamd64", "M\texposure\t1",
             "S\ttcp\t0.0.0.0\t8080\t/usr/sbin/docker-proxy\tdocker-proxy\tdocker.io"]
    if host_web:
        lines.append("S\ttcp\t0.0.0.0\t443\t/usr/sbin/nginx\tnginx\tnginx-core")
    if proxy is not None:
        lines += ["M\tfact.nginx.conf_files\t3", f"M\tfact.nginx.proxy\t{proxy}"]
    lines += [
        "K\tbegin\tsyn-web\tsyn/web:1\tsha256:aaa\tbridge\t0.0.0.0|8080|80/tcp :::|8080|80/tcp \tbridge| \t/app\ttraefik.router ",
        "M\tos.id\talpine", "M\tos.version_id\t3.20.3", "M\tos.pretty\tAlpine Linux v3.20", "M\tfact.container\t1",
        "P\tapk\tnginx\t1.26.2-r0\tnginx\tx86_64", "P\tapk\tbusybox\t1.36.1-r29\tbusybox\tx86_64",
        "K\tend",
        f"K\tbegin\tsyn-db\tsyn/db:1\tsha256:bbb\t{db_net}\t\t{db_net}| ",
        "M\tos.id\tdebian", "M\tos.version_id\t12", "M\tfact.container\t1",
        "P\tdeb\tpostgresql-15\t15.5-0+deb12u1\tpostgresql-15\tamd64",
        "L\tPyPI\tDjango\t4.2.1\t/usr/local/lib/python3.11/site-packages",
        "F\tbegin\tpackage-lock.json\t/app/package-lock.json\t60", "F\tinstalled\tlodash ",
        "X\t{\"lockfileVersion\": 3, \"packages\": {\"node_modules/lodash\": {\"version\": \"4.17.15\"}}}", "F\tend",
        "K\tend",
        "K\tbegin\t../evil\tx\tx\tbridge\t\t", "P\tdeb\tsyn-x\t1\tsyn-x\tamd64", "K\tend"]
    return "\n".join(lines) + "\n"


class ParseTest(unittest.TestCase):
    def test_blocks(self):
        m = inventory.parse_collector_output(text())
        self.assertEqual([c["name"] for c in m["containers"]], ["syn-web", "syn-db"])
        web = m["containers"][0]
        self.assertEqual(web["ports"][0], {"address": "0.0.0.0", "port": 8080, "container_port": "80/tcp"})
        self.assertEqual(web["networks"], [{"name": "bridge", "ip": ""}])
        self.assertEqual(web["manifest"]["os"]["id"], "alpine")
        self.assertEqual({c["name"] for c in web["manifest"]["components"]}, {"nginx", "busybox"})
        # the host's own packages do not include a container's
        self.assertNotIn("postgresql-15", {c["name"] for c in m["components"]})
        self.assertTrue(any("unusable name" in w for w in m["warnings"]))
        self.assertEqual(web["workdir"], "/app")
        self.assertEqual(web["routing"], ["traefik.router"])
        db = m["containers"][1]["manifest"]["components"]
        self.assertEqual(sorted((c.get("ecosystem"), c["name"]) for c in db if c["class"] == "ecosystem"),
                         [("PyPI", "Django"), ("npm", "lodash")])

    def test_rpm_container(self):
        """An rpm container's packages (read from a copy of its database) are its own, with its own distribution."""
        m = inventory.parse_collector_output("\n".join([
            "#fleetvuln-inventory 1", "M\thostname\tsyn-rh", "M\tos.id\tdebian", "M\tos.version_id\t12",
            "K\tbegin\tsyn-ubi\tsyn/ubi:9\tsha256:ccc\tbridge\t\tbridge| \t/\t",
            "M\tos.id\trocky", "M\tos.version_id\t9.5", "M\tfact.container\t1",
            "P\trpm\topenssl-libs\t3.2.2-6.el9_5\topenssl-3.2.2-6.el9_5.src.rpm\tx86_64\t1\tRocky Enterprise Software Foundation",
            "K\tend"]) + "\n")
        sub = m["containers"][0]["manifest"]
        self.assertEqual(sub["os"]["id"], "rocky")
        c = sub["components"][0]
        self.assertEqual((c["pkg_type"], c["name"], c["version"], c["source_name"]), ("rpm", "openssl-libs", "1:3.2.2-6.el9_5", "openssl"))
        self.assertEqual(m["components"], [])

    def test_push_restriction_reaches_containers(self):
        m = inventory.parse_inventory_text(text())
        m["containers"][0]["manifest"]["host"]["id"] = "syn-other"
        m["containers"][0]["manifest"]["facts"]["eol_override"] = False
        r = inventory.restrict_push_manifest(m)
        sub = r["containers"][0]["manifest"]
        self.assertNotIn("id", sub["host"])
        self.assertNotIn("eol_override", sub["facts"])
        self.assertEqual(sub["facts"].get("container"), "1")


class RoutesTest(unittest.TestCase):
    def facts(self, web=True):
        ls = [{"proto": "tcp", "address": "0.0.0.0", "port": 8080, "exe": "/usr/sbin/docker-proxy", "process": "docker-proxy"}]
        if web:
            ls.append({"proto": "tcp", "address": "0.0.0.0", "port": 443, "exe": "/usr/sbin/nginx", "process": "nginx"})
        return {"exposure": {"addresses": ["203.0.113.61"], "listeners": ls}}

    def ctrs(self):
        return [
            {"name": "pub", "network_mode": "syn-front", "ports": [{"address": "0.0.0.0", "port": 8080, "container_port": "80/tcp"}],
             "networks": [{"name": "syn-front", "ip": ""}]},
            {"name": "app", "network_mode": "syn-front", "ports": [], "networks": [{"name": "syn-front", "ip": ""}]},
            {"name": "local", "network_mode": "bridge", "ports": [{"address": "127.0.0.1", "port": 5432, "container_port": "5432/tcp"}],
             "networks": [{"name": "bridge", "ip": ""}]},
            {"name": "none", "network_mode": "none", "ports": [], "networks": []},
            {"name": "hostnet", "network_mode": "host", "ports": [], "networks": []},
            {"name": "side", "network_mode": "container:local", "ports": [], "networks": []}]

    def test_routes(self):
        r = {k: v[0] for k, v in container_routes(self.facts(), False, self.ctrs()).items()}
        self.assertEqual(r, {"pub": "published", "app": "via-container", "local": "via-host-proxy",
                             "none": "no-network", "hostnet": "host-network", "side": "shared-netns"})
        # without a public web server on the host, a container published on loopback only is out of reach,
        # and so is one sharing its network namespace
        r = {k: v[0] for k, v in container_routes(self.facts(web=False), False, self.ctrs()).items()}
        self.assertEqual((r["local"], r["side"], r["app"]), ("isolated", "isolated", "via-container"))

    def test_nginx_proxy_targets(self):
        """With nginx's forwarding targets known, a container it does not forward to is out of reach."""
        def routes(proxy, extra=()):
            f = self.facts()
            f["nginx.proxy"] = proxy
            f["exposure"]["listeners"] += list(extra)
            return {k: v for k, v in container_routes(f, False, self.ctrs() + [
                {"name": "api", "network_mode": "syn-back", "ports": [], "networks": [{"name": "syn-back", "ip": "fd12::7"}]},
                {"name": "named", "network_mode": "syn-back", "ports": [], "networks": [{"name": "syn-back", "ip": ""}]}]).items()}
        r = routes("127.0.0.1:5432 [fd12::7]:8000 named:3000 192.0.2.10:9000")
        self.assertEqual((r["local"][0], r["named"][0], r["api"][0]), ("proxied", "proxied", "proxied"))
        self.assertIn("127.0.0.1:5432", r["local"][1])
        r = routes("127.0.0.1:5432 [fd12::7]:8000")
        self.assertEqual((r["api"][0], r["named"][0]), ("proxied", "isolated"))
        self.assertIn("nginx forwards only to", r["named"][1])
        # nothing forwarded to it: out of reach, and so is the container sharing its namespace
        r = routes("127.0.0.1:3000")
        self.assertEqual((r["local"][0], r["side"][0], r["app"][0]), ("isolated", "isolated", "via-container"))
        # a target set at run time, or another public web server whose routes are not read: the path stays open
        self.assertEqual(routes("variable 127.0.0.1:3000")["local"][0], "via-host-proxy")
        haproxy = {"proto": "tcp", "address": "0.0.0.0", "port": 80, "exe": "/usr/sbin/haproxy", "process": "haproxy"}
        self.assertEqual(routes("127.0.0.1:3000", [haproxy])["local"][0], "via-host-proxy")

    def test_apache_and_haproxy_targets(self):
        """Apache's and HAProxy's forwarding targets are read like nginx's; each public web server counts apart."""
        apache = {"proto": "tcp", "address": "0.0.0.0", "port": 443, "exe": "/usr/sbin/apache2", "process": "apache2"}
        haproxy = {"proto": "tcp", "address": "0.0.0.0", "port": 80, "exe": "/usr/sbin/haproxy", "process": "haproxy"}

        def routes(listeners, **facts):
            f = self.facts(web=False)
            f["exposure"]["listeners"] += listeners
            f.update(facts)
            return container_routes(f, False, self.ctrs())
        r = routes([apache], **{"apache.proxy": "127.0.0.1:5432 unix:/run/php/php8.2-fpm.sock"})
        self.assertEqual((r["local"][0], r["side"][0]), ("proxied", "shared-netns"))
        r = routes([apache], **{"apache.proxy": "127.0.0.1:3000"})
        self.assertEqual((r["local"][0], r["side"][0]), ("isolated", "isolated"))
        self.assertIn("apache2 forwards only to 127.0.0.1:3000", r["local"][1])
        # a destination set per request, or configuration not read (an older collector): the path stays open
        self.assertEqual(routes([apache], **{"apache.proxy": "variable"})["local"][0], "via-host-proxy")
        self.assertEqual(routes([apache])["local"][0], "via-host-proxy")
        # two servers: each must be closed for the container to be out of reach
        both = {"apache.proxy": "127.0.0.1:3000", "haproxy.proxy": "127.0.0.1:8080"}
        self.assertEqual(routes([apache, haproxy], **both)["local"][0], "isolated")
        self.assertEqual(routes([apache, haproxy], **{**both, "haproxy.proxy": "127.0.0.1:5432"})["local"][0], "proxied")
        self.assertEqual(routes([apache, haproxy], **{"apache.proxy": "127.0.0.1:3000"})["local"][0], "via-host-proxy")

    def test_proxy_containers(self):
        """A published proxy container routes by its own configuration on the target: read it, not assume it."""
        def route(image, proxy_hints, target_hints):
            cs = [{"name": "edge", "image": image, "network_mode": "syn-front", "routing": proxy_hints,
                   "ports": [{"address": "0.0.0.0", "port": 443, "container_port": "443/tcp"}],
                   "networks": [{"name": "syn-front", "ip": ""}]},
                  {"name": "app", "image": "syn/app:1", "network_mode": "syn-front", "routing": target_hints, "ports": [],
                   "networks": [{"name": "syn-front", "ip": ""}]}]
            return container_routes(self.facts(web=False), False, cs)["app"]
        self.assertEqual(route("traefik:v3.1", [], ["traefik.router"])[0], "proxied")
        self.assertIn("edge routes to it (Traefik labels)", route("traefik:v3.1", [], ["traefik.enable=true"])[1])
        # Traefik's default: every container on its networks, whatever Host header the attacker sends
        self.assertEqual(route("docker.io/library/traefik:v3.1", [], [])[0], "via-container")
        self.assertEqual(route("traefik:v3.1", ["exposedbydefault=false"], [])[0], "isolated")
        self.assertIn("traefik.enable=true", route("traefik:v3.1", ["exposedbydefault=false"], [])[1])
        self.assertEqual(route("traefik:v3.1", [], ["traefik.enable=false"])[0], "isolated")
        self.assertEqual(route("lucaslorentz/caddy-docker-proxy:2.9", [], ["caddy"])[0], "proxied")
        self.assertEqual(route("lucaslorentz/caddy-docker-proxy:2.9", [], [])[0], "isolated")
        self.assertEqual(route("nginxproxy/nginx-proxy:1.6", [], ["virtual_host"])[0], "proxied")
        self.assertEqual(route("nginxproxy/nginx-proxy:1.6", [], [])[0], "isolated")
        # any other proxy image: what it forwards to is not read, so the path stays open
        self.assertEqual(route("caddy:2", [], [])[0], "via-container")
        self.assertEqual(route("syn/edge:1", [], [])[0], "via-container")

    def test_kubernetes_pods(self):
        """Pods read through crictl: a hostPort is published; a pod without one stays open (a Service or Ingress of
        the cluster may route to it), never isolated; hostNetwork shares the host's listeners."""
        lines = ["#fleetvuln-inventory 1", "M\thostname\tsyn-node", "M\tos.id\tdebian", "M\tos.version_id\t12"]
        for head in ("default.syn-hp.web\tsyn/web:1\tsha256:aaa\tkubernetes\t|8088|80/tcp \tkubernetes|fd12::6 \t/\t",
                     "default.syn-db.db\tsyn/db:1\tsha256:bbb\tkubernetes\t\tkubernetes|fd12::5 \t/\t",
                     "default.syn-hn.tool\tsyn/tool:1\tsha256:ccc\thost\t\t\t/\t"):
            lines += ["K\tbegin\t" + head, "M\tos.id\talpine", "K\tend"]
        cs = inventory.parse_collector_output("\n".join(lines) + "\n")["containers"]
        self.assertEqual([c["name"] for c in cs], ["default.syn-hp.web", "default.syn-db.db", "default.syn-hn.tool"])
        self.assertEqual(cs[0]["ports"], [{"address": "0.0.0.0", "port": 8088, "container_port": "80/tcp"}])
        r = container_routes(self.facts(web=False), False, cs[1:])
        self.assertEqual((r["default.syn-db.db"][0], r["default.syn-hn.tool"][0]), ("cluster", "host-network"))
        self.assertIn("Service or Ingress", r["default.syn-db.db"][1])
        # with a hostPort pod on the pod network, which may route to the others
        r = {k: v[0] for k, v in container_routes(self.facts(web=False), False, cs).items()}
        self.assertEqual((r["default.syn-hp.web"], r["default.syn-db.db"]), ("published", "via-container"))

    def test_rootless_podman(self):
        """Rootless Podman of another user, read from /proc by the collector: pasta's ports, a rootlessport's host
        sockets (their container port is not known), aardvark's networks."""
        z = "0000:0000:0000:0000:0000:0000:0000:0000"
        lines = ["#fleetvuln-inventory 1", "M\thostname\tsyn-pod", "M\tos.id\tdebian", "M\tos.version_id\t12"]
        for head in ("syn.web\tsyn/web:1\tbbb\trootless\t|8080|80/tcp \t\t/\t",
                     "syn.db\tsyn/db:1\tccc\trootless\t\t\t/\t",
                     f"syn.edge\tsyn/edge:1\tddd\tsynnet\t{z}|9443|?/tcp \tsynnet|fd12::3 \t/\t",
                     "syn.app\tsyn/app:1\teee\tsynnet\t127.0.0.1|9090|?/tcp \tsynnet|fd12::2 \t/\t"):
            lines += ["K\tbegin\t" + head, "M\tos.id\talpine", "K\tend"]
        cs = inventory.parse_collector_output("\n".join(lines) + "\n")["containers"]
        self.assertEqual(cs[2]["ports"], [{"address": "::", "port": 9443, "container_port": "?/tcp"}])
        r = {k: v[0] for k, v in container_routes(self.facts(web=False), False, cs).items()}
        self.assertEqual(r, {"syn.web": "published", "syn.db": "isolated", "syn.edge": "published",
                             "syn.app": "via-container"})

    def test_private_publish_counts_behind_nat_label(self):
        c = [{"name": "lan", "network_mode": "bridge", "ports": [{"address": "fd12::5", "port": 80, "container_port": "80/tcp"}],
              "networks": []}]
        self.assertEqual(container_routes(self.facts(web=False), False, c)["lan"][0], "isolated")
        self.assertEqual(container_routes(self.facts(web=False), True, c)["lan"][0], "published")


class EndToEndTest(unittest.TestCase):
    def run_case(self, tmp, **kw):
        db = make_db(tmp)
        config.apply(db, {"hosts": [{"id": "syn-dock"}]}, HUMAN)
        res = inventory.ingest_text(db, text(**kw), SYSTEM, host_id="syn-dock")
        o = OSVSource(db, {}, Fetcher(offline=True), tmp)
        o.import_record(osv("ALPINE-CVE-2099-7501", ["CVE-2099-7501"], [aff("Alpine:v3.20", "nginx", fixed="1.26.3-r0")],
                            severity=NET))
        o.import_record(osv("GHSA-syn-7503", ["CVE-2099-7503"], [aff("PyPI", "django", fixed="4.2.2")], severity=NET))
        o.import_record(osv("DEBIAN-CVE-2099-7502", ["CVE-2099-7502"], [aff("Debian:12", "postgresql-15", fixed="15.6-0+deb12u1")],
                            severity=NET))
        o.mark_families_synced()
        runner.correlate(db, log=lambda m: None)
        f = {(r["host_id"], r["vuln_id"]): r for r in db.q("SELECT * FROM findings")}
        return db, res, f

    def state(self, row):
        return loads(row["explanation"])["reachability"]["state"]

    def test_findings_per_container(self):
        with TempDir() as tmp:
            db, res, f = self.run_case(tmp)
            self.assertEqual([c["host_id"] for c in res["containers"]], ["syn-dock/syn-web", "syn-dock/syn-db"])
            web = db.one("SELECT * FROM hosts WHERE id='syn-dock/syn-web'")
            self.assertEqual((web["kind"], web["os_id"], web["kernel_release"]), ("image", "alpine", None))
            self.assertFalse(db.q("SELECT 1 FROM components WHERE host_id='syn-dock/syn-web' AND class='kernel'"))
            self.assertEqual(loads(db.one("SELECT facts FROM hosts WHERE id='syn-dock'")[0])["containers"],
                             ["syn-dock/syn-web", "syn-dock/syn-db"])
            n = f[("syn-dock/syn-web", "CVE-2099-7501")]
            self.assertEqual(n["verdict"], "affected")
            # nginx's port is published; which process answers there is not visible from the host
            self.assertEqual(self.state(n), "unverified")
            self.assertIn("container that publishes", loads(n["explanation"])["reachability"]["why"])
            self.assertEqual(n["priority"], "P1")
            p = f[("syn-dock/syn-db", "CVE-2099-7502")]
            self.assertEqual(self.state(p), "unverified")  # the host's public nginx may forward to it
            self.assertIn("may forward", loads(p["explanation"])["reachability"]["why"])
            # the application's dependencies in a container input reaches: open
            d = f[("syn-dock/syn-db", "CVE-2099-7503")]
            self.assertEqual(self.state(d), "unverified")
            self.assertIn("a dependency of the application the container runs", loads(d["explanation"])["reachability"]["why"])
            # nothing from a container lands on the host itself
            self.assertFalse([k for k in f if k[0] == "syn-dock"])

    def test_isolated_container(self):
        with TempDir() as tmp:
            db, res, f = self.run_case(tmp, host_web=False, db_net="syn-back")
            p = f[("syn-dock/syn-db", "CVE-2099-7502")]
            self.assertEqual(self.state(p), "unreachable")
            self.assertNotEqual(p["priority"], "P1")
            self.assertEqual(self.state(f[("syn-dock/syn-db", "CVE-2099-7503")]), "unreachable")

    def test_nginx_forwards_elsewhere(self):
        with TempDir() as tmp:
            db, res, f = self.run_case(tmp, proxy="127.0.0.1:3000")
            p = f[("syn-dock/syn-db", "CVE-2099-7502")]
            self.assertEqual(self.state(p), "unreachable")
            self.assertIn("nginx forwards only to 127.0.0.1:3000", loads(p["explanation"])["reachability"]["why"])

    def test_reingest_is_stable(self):
        with TempDir() as tmp:
            db, res, f = self.run_case(tmp)
            seq = {r["id"]: r["seq"] for r in db.q("SELECT id, seq FROM hosts")}
            inventory.ingest_text(db, text(), SYSTEM, host_id="syn-dock")
            self.assertEqual(seq, {r["id"]: r["seq"] for r in db.q("SELECT id, seq FROM hosts")})


if __name__ == "__main__":
    unittest.main()
