"""Services that answer without authentication (Redis, memcached, MongoDB, Elasticsearch, the Docker API): a finding
without a CVE, FV-EXPOSURE-*, from the collector's check of the running instance, reached like any listening service
and remediated by turning authentication on."""
import os
import shutil
import subprocess
import unittest

from helpers import HUMAN, TempDir, make_db

from fleetvuln import config, inventory, noauth
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM, loads

REDIS = "/usr/bin/redis-server"


def text(auth=(), listeners=()):
    lines = ["#fleetvuln-inventory 1", "M\thostname\tsyn-na", "M\tmachine_id\tmid-syn-na", "M\tos.id\tdebian",
             "M\tos.version_id\t12", "M\taddresses\t203.0.113.83", "M\texposure\t1"] + list(listeners) + list(auth)
    return "\n".join(lines) + "\n"


def run(db, auth=(), listeners=()):
    inventory.ingest_text(db, text(auth, listeners), SYSTEM, host_id="syn-na")
    runner.correlate(db, log=lambda m: None)
    return {r["vuln_id"]: r for r in db.q("SELECT * FROM findings")}


class ParseTest(unittest.TestCase):
    def test_records(self):
        m = inventory.parse_collector_output(text([
            f"A\tredis\toff\t{REDIS}\tno-password protected-mode-off",
            f"A\tredis\ton\t{REDIS}\trequirepass",               # a second instance of the same program
            "A\tmemcached\toff\t-\tno-sasl",
            "A\tsyn-unknown\toff\t-\t",                           # not in the catalog
            "A\tredis\tmaybe\t-\t"]))                             # not a state
        c = {(x["name"], x["path"]): x for x in m["components"] if x["class"] == "exposure"}
        self.assertEqual(sorted(c), [("memcached", ""), ("redis", REDIS)])
        self.assertEqual(c[("redis", REDIS)]["version"], "off")   # the worst of its instances
        self.assertEqual(c[("redis", REDIS)]["extra"]["why"], ["no-password", "protected-mode-off"])
        self.assertEqual(sum("authentication check" in w for w in m["warnings"]), 2)

    def test_catalog_ids(self):
        for name, s in noauth.services().items():
            self.assertTrue(s["id"].startswith("FV-EXPOSURE-"), name)
            self.assertTrue(s["vector"].startswith("CVSS:3.1/AV:N/"), name)


class CollectorTest(unittest.TestCase):
    """au_val, the collector's reader of 'key value', 'key: value' and 'key = value' lines, in every shell."""
    CONF = ("# requirepass commented-out\n"
            "port 6380\n"
            "requirepass   \"syn-secret\"   # trailing comment\n"
            "protected-mode no\n"
            "xpack.security.enabled: false\n"
            "protected-mode yes\n")      # the last active line wins

    def test_values(self):
        col = os.path.join(os.path.dirname(__file__), "..", "fleetvuln", "collectors", "collect.sh")
        with open(col) as f:
            src = f.read()
        fn = src[src.index("au_val() {"):src.index("au_redis() {")]
        shells = [s.split() for s in ("dash", "bash", "busybox sh") if shutil.which(s.split()[0])] or [["sh"]]
        with TempDir() as tmp:
            conf = os.path.join(tmp, "x.conf")
            with open(conf, "w") as f:
                f.write(self.CONF)
            script = fn + 'for k in port requirepass protected-mode "xpack\\.security\\.enabled" aclfile; do ' \
                          'printf "%s|" "$(au_val "$1" "$k")"; done\n'
            for sh in shells:
                r = subprocess.run(sh + ["-c", script, "sh", conf], capture_output=True, text=True, timeout=30)
                with self.subTest(sh=sh[0]):
                    self.assertEqual(r.stderr, "")
                    self.assertEqual(r.stdout, "6380|syn-secret|yes|false||")


def shell_run(fn_from: str, fn_to: str, body: str, files: dict) -> dict:
    """Run collector functions (the text from fn_from up to fn_to) in every shell; {shell: (stdout, stderr)}."""
    col = os.path.join(os.path.dirname(__file__), "..", "fleetvuln", "collectors", "collect.sh")
    with open(col) as f:
        src = f.read()
    # the collector's helpers (meta, warn, cap, ...) and fd 3 open, as the collector runs its body
    helpers_src = src[src.index("say() {"):src.index("# everything below writes to stdout")]
    fn = helpers_src + "{\n" + src[src.index(fn_from):src.index(fn_to)]
    shells = [s.split() for s in ("dash", "bash", "busybox sh") if shutil.which(s.split()[0])] or [["sh"]]
    out = {}
    with TempDir() as tmp:
        for name, content in files.items():
            with open(os.path.join(tmp, name), "w") as f:
                f.write(content)
        for sh in shells:
            r = subprocess.run(sh + ["-c", fn + body + "\n} 3>&1", "sh", tmp], capture_output=True, text=True, timeout=30)
            out[sh[0]] = (r.stdout, r.stderr)
    return out


class ConfigReaderTest(unittest.TestCase):
    INI = ("[server]\nhttp_port = 3000\n[auth.anonymous]\n; enabled = true\nenabled = false\n"
           "  enabled = true  \n[auth.proxy]\nenabled = true\n")
    YAML = ("kind: KubeletConfiguration\nauthentication:\n  anonymous:\n    enabled: true  # test\n"
            "  webhook:\n    enabled: false\nauthorization:\n  mode: \"Webhook\"\nlist:\n  - mode: x\n")

    def test_ini_and_yaml(self):
        body = ('printf "%s|" "$(au_ini "$1/g.ini" auth.anonymous enabled)" "$(au_ini "$1/g.ini" auth.proxy whitelist)" '
                '"$(au_yaml "$1/k.yaml" authentication.anonymous.enabled)" "$(au_yaml "$1/k.yaml" authorization.mode)" '
                '"$(au_yaml "$1/k.yaml" authentication.webhook.enabled)" "$(au_yaml "$1/k.yaml" list.mode)"\n')
        for sh, (out, err) in shell_run("au_ini() {", "au_grafana() {", body,
                                        {"g.ini": self.INI, "k.yaml": self.YAML}).items():
            with self.subTest(sh=sh):
                self.assertEqual(err, "")
                self.assertEqual(out, "true||true|Webhook|false||")

    def test_kubelet_rules(self):
        cases = {"--config=$D/none.yaml": "unknown", "": "off",                   # flags' defaults: AlwaysAllow
                 "--config=$D/empty.yaml": "on", "--config=$D/open.yaml": "off",  # the file's defaults are safe
                 "--config=$D/open.yaml --authorization-mode=Webhook": "on",
                 "--anonymous-auth=false": "on"}
        body = 'D=$1\n' + "".join(f'set -- kubelet {a}; v=$(au_kubelet "$@"); echo "${{v%% *}}"\n' for a in cases)
        files = {"empty.yaml": "kind: KubeletConfiguration\n",
                 "open.yaml": "authentication:\n  anonymous:\n    enabled: true\nauthorization:\n  mode: AlwaysAllow\n"}
        for sh, (out, err) in shell_run("au_ini() {", "au_prometheus() {", body, files).items():
            with self.subTest(sh=sh):
                self.assertEqual(err, "")
                self.assertEqual(out.split(), list(cases.values()))


class FindingTest(unittest.TestCase):
    def setUp(self):
        self.tmp = TempDir()
        self.db = make_db(self.tmp.__enter__())
        config.apply(self.db, {"hosts": [{"id": "syn-na"}]}, HUMAN)

    def tearDown(self):
        self.tmp.__exit__(None, None, None)

    def test_open_and_public(self):
        f = run(self.db, [f"A\tredis\toff\t{REDIS}\tno-password protected-mode-off"],
                [f"S\ttcp\t0.0.0.0\t6379\t{REDIS}\tredis-server\tredis-server"])
        r = f["FV-EXPOSURE-REDIS"]
        e = loads(r["explanation"])
        self.assertEqual((r["verdict"], r["priority"]), ("affected", "P1"))
        self.assertEqual(e["reachability"]["state"], "reachable")
        self.assertIn("protected mode is off", e["checks"][0]["evidence"])
        self.assertEqual(loads(r["remediation"])["action"], "configure")
        self.assertEqual(self.db.one("SELECT severity FROM vulns WHERE id='FV-EXPOSURE-REDIS'")[0], "critical")

    def test_loopback_only(self):
        f = run(self.db, [f"A\tredis\toff\t{REDIS}\tno-password protected-mode-off"],
                [f"S\ttcp\t127.0.0.1\t6379\t{REDIS}\tredis-server\tredis-server",
                 "S\ttcp\t0.0.0.0\t22\t/usr/sbin/sshd\tsshd\topenssh-server"])
        e = loads(f["FV-EXPOSURE-REDIS"]["explanation"])
        self.assertEqual(e["reachability"]["state"], "unreachable")
        self.assertIn("no public address", e["reachability"]["why"])
        self.assertNotEqual(f["FV-EXPOSURE-REDIS"]["priority"], "P1")

    def test_unknown_is_possible(self):
        f = run(self.db, ["A\tmemcached\tunknown\t-\tconfig-unreadable"],
                ["S\ttcp\t0.0.0.0\t11211\t-\t-\t-"])            # a collector without root: nothing attributed
        r = f["FV-EXPOSURE-MEMCACHED"]
        self.assertEqual(r["verdict"], "possibly-affected")
        self.assertEqual(loads(r["explanation"])["reachability"]["state"], "unverified")

    def test_turned_on_remediates(self):
        run(self.db, ["A\tmongodb\toff\t/usr/bin/mongod\tauthorization-not-enabled"],
            ["S\ttcp\t0.0.0.0\t27017\t/usr/bin/mongod\tmongod\tmongodb-org-server"])
        f = run(self.db, ["A\tmongodb\ton\t/usr/bin/mongod\tauthorization-enabled"],
                ["S\ttcp\t0.0.0.0\t27017\t/usr/bin/mongod\tmongod\tmongodb-org-server"])
        self.assertEqual(f["FV-EXPOSURE-MONGODB"]["verdict"], "not-affected")
        self.assertNotEqual(f["FV-EXPOSURE-MONGODB"]["state"], "new")

    def test_a_runtime_is_matched_by_its_ports(self):
        java = "/usr/lib/jvm/bin/java"
        f = run(self.db, [f"A\tjenkins\toff\t{java}\tsecurity-disabled",
                          f"A\telasticsearch\toff\t{java}\txpack-security-disabled"],
                [f"S\ttcp\t0.0.0.0\t9200\t{java}\tjava\t-"])
        jen = loads(f["FV-EXPOSURE-JENKINS"]["explanation"])["reachability"]
        es = loads(f["FV-EXPOSURE-ELASTICSEARCH"]["explanation"])["reachability"]
        self.assertEqual(es["state"], "reachable")
        self.assertEqual(jen["state"], "unverified")      # java listens, but not on a port Jenkins uses
        self.assertIn("whether that listener is jenkins is not known", jen["why"])

    def test_catalog_is_stored_once(self):
        run(self.db)
        seq = self.db.one("SELECT MAX(seq) FROM vulns")[0]
        self.assertEqual(noauth.sync_catalog(self.db), 0)          # unchanged: nothing rewritten
        self.assertEqual(self.db.one("SELECT MAX(seq) FROM vulns")[0], seq)


if __name__ == "__main__":
    unittest.main()


class WebrootTest(unittest.TestCase):
    """Files nobody meant to publish, in what nginx serves (FV-EXPOSURE-WEBROOT-*)."""
    NGINX = "S\ttcp\t0.0.0.0\t443\t/usr/sbin/nginx\tnginx\tnginx-core"

    def setUp(self):
        self.tmp = TempDir()
        self.db = make_db(self.tmp.__enter__())
        config.apply(self.db, {"hosts": [{"id": "syn-na"}]}, HUMAN)

    def tearDown(self):
        self.tmp.__exit__(None, None, None)

    def findings(self, records, roots="/srv/sites/a"):
        lines = [f"M\tfact.nginx.roots\t{roots}", "M\tfact.nginx.conf_files\t2", "M\tfact.nginx.upstreams\t"] + records
        return run(self.db, lines, [self.NGINX])

    def test_served_files(self):
        f = self.findings(["A\twebroot-env\toff\t/srv/sites/a/.env\tdotfiles-served",
                           "A\twebroot-dump\toff\t/srv/sites/a/wp-content/backup.sql\tserved",
                           "A\twebroot-git\ton\t/srv/sites/a/.git\tdotfiles-denied"])
        env = f["FV-EXPOSURE-WEBROOT-ENV"]
        e = loads(env["explanation"])
        self.assertEqual((env["verdict"], e["reachability"]["state"]), ("affected", "reachable"))
        self.assertIn("anyone can request .env", e["reachability"]["why"])
        self.assertEqual(loads(env["remediation"])["action"], "remove-file")
        self.assertEqual(loads(f["FV-EXPOSURE-WEBROOT-DUMP"]["explanation"])["reachability"]["state"], "reachable")
        self.assertNotIn("FV-EXPOSURE-WEBROOT-GIT", f)            # every server block refuses dot files

    def test_not_served(self):
        f = self.findings(["A\twebroot-dump\toff\t/srv/old/backup.sql\tserved"])
        e = loads(f["FV-EXPOSURE-WEBROOT-DUMP"]["explanation"])["reachability"]
        self.assertEqual(e["state"], "unreachable")
        self.assertIn("no document root nginx serves contains it", e["why"])


class DotfileRuleTest(unittest.TestCase):
    """The collector's reading of nginx server blocks: which roots refuse names starting with a dot."""
    CONF = """
server {
    listen 80;
    root /srv/a;
    location / { try_files $uri /index.php; }
}
server {
    listen 8080;
    root "/srv/b/";
    location ~ /\\.(?!well-known) { deny all; }
}
server { listen 8081; root /srv/a; location ^~ /. { return 404; } }
upstream x { server 127.0.0.1:9000; }
server { root /srv/c; location ~ /\\.ht { deny all; } }
"""

    def test_rule_per_root(self):
        col = os.path.join(os.path.dirname(__file__), "..", "fleetvuln", "collectors", "collect.sh")
        with open(col) as f:
            src = f.read()
        start = src.index('NGDOT="$NGDOT\n$(printf') + len('NGDOT="$NGDOT\n$(')
        pipeline = src[start:src.index("')\"", start) + 1]
        shells = [s.split() for s in ("dash", "bash", "busybox sh") if shutil.which(s.split()[0])] or [["sh"]]
        for sh in shells:
            r = subprocess.run(sh + ["-c", 'body=$(cat)\n' + pipeline + "\n"], input=self.CONF, capture_output=True,
                               text=True, timeout=30)
            with self.subTest(sh=sh[0]):
                self.assertEqual(r.stderr, "")
                # /srv/c denies .ht only, which leaves .git and .env open
                self.assertEqual(sorted(r.stdout.split("\n")[:-1]),
                                 ["/srv/a deny", "/srv/a open", "/srv/b deny", "/srv/c open"])


class NewServiceCheckTest(unittest.TestCase):
    """S3: Ollama, vLLM, Open WebUI, MCP bridges, Jolokia, etcd and Kibana, judged in every shell."""
    START, END = "au_ini() {", 'if [ "${FV_AUTH:-1}" = 1 ]'

    def verdicts(self, body: str, files: dict) -> dict:
        return shell_run(self.START, self.END, 'D=$1\n' + body, files)

    def test_environment_and_flags(self):
        # au_env reads a process's environment as it was started: a child started with the variable stands in
        body = ('env VLLM_API_KEY=syn-key WEBUI_AUTH=False sleep 5 & k=$!\n'
                'env VLLM_API_KEY= sleep 5 & n=$!\n'
                # env sets the variables when it runs sleep: wait for that before reading the environment
                'for q in $k $n; do i=0; until tr "\\000" " " < /proc/$q/cmdline 2>/dev/null | grep -q "^sleep"; '
                'do i=$((i + 1)); [ $i -lt 100000 ] || break; done; done\n'
                'v() { r=$("$@"); echo "${r%% *}"; }\n'
                'v au_vllm $n vllm serve syn-model --port 8000\n'
                'v au_vllm $n vllm serve syn-model --api-key=syn\n'
                'v au_vllm $k vllm serve syn-model\n'
                'v au_vllm 999999999 vllm serve syn-model\n'
                'v au_webui $k\nv au_webui $n\nv au_webui 999999999\n'
                'kill $k $n 2>/dev/null\n')
        for sh, (out, err) in self.verdicts(body, {}).items():
            with self.subTest(sh=sh):
                self.assertEqual(err, "")
                self.assertEqual(out.split(), ["off", "on", "on", "unknown", "off", "on", "unknown"])

    def test_config_files(self):
        cases = {
            "au_etcd 999999999 etcd --client-cert-auth": "on",
            "au_etcd 999999999 etcd --client-cert-auth=true": "on",
            "au_etcd 999999999 etcd --config-file $D/etcd.yaml": "on",
            "au_etcd 999999999 etcd --listen-client-urls http://0.0.0.0:2379": "unknown",
            "au_kibana node src/cli/dist -c $D/open.yml": "off",
            "au_kibana node src/cli/dist --config=$D/creds.yml": "on",
            "au_kibana node src/cli/dist -c $D/off.yml": "off",
            "au_kibana node src/cli/dist -c $D/none.yml": "unknown",
            "au_jolokia java -javaagent:/opt/syn/jolokia-agent.jar=port=8778,host=0.0.0.0 -jar syn.jar": "off",
            "au_jolokia java -javaagent:/opt/syn/jolokia-agent.jar -jar syn.jar": "off",
            "au_jolokia java -javaagent:/opt/syn/jolokia-agent.jar=port=8778,user=syn,password=syn -jar s.jar": "on",
            "au_jolokia java -javaagent:/opt/syn/jolokia-agent.jar=config=$D/jol.properties": "on",
        }
        body = 'v() { r=$("$@"); echo "${r%% *}"; }\n' + "".join(f"v {c}\n" for c in cases)
        files = {"etcd.yaml": "name: syn\nclient-cert-auth: true\n",
                 "open.yml": "server.host: 0.0.0.0\n",
                 "creds.yml": "elasticsearch:\n  hosts: [https://es.example.internal:9200]\n"
                              "  serviceAccountToken: syn-token\n",
                 "off.yml": "xpack.security.enabled: false\nelasticsearch.username: kibana_system\n",
                 "jol.properties": "port=8778\nuser=syn\n"}
        for sh, (out, err) in self.verdicts(body, files).items():
            with self.subTest(sh=sh):
                self.assertEqual(err, "")
                self.assertEqual(out.split(), list(cases.values()))

    def test_catalog_has_the_new_services(self):
        for name in ("ollama", "vllm", "open-webui", "mcp-bridge", "jolokia", "etcd", "kibana"):
            self.assertIn(name, noauth.services())


class NewServiceFindingTest(unittest.TestCase):
    def setUp(self):
        self.tmp = TempDir()
        self.db = make_db(self.tmp.__enter__())
        config.apply(self.db, {"hosts": [{"id": "syn-na"}]}, HUMAN)

    def tearDown(self):
        self.tmp.__exit__(None, None, None)

    def test_reach(self):
        py, node = "/usr/bin/python3.11", "/usr/share/kibana/node/bin/node"
        f = run(self.db, ["A\tollama\toff\t/usr/local/bin/ollama\tno-authentication-built-in",
                          f"A\tvllm\toff\t{py}\tno-api-key",
                          f"A\tkibana\toff\t{node}\tno-elasticsearch-credentials",
                          "A\tetcd\tunknown\t/usr/local/bin/etcd\tno-client-cert-auth"],
                ["S\ttcp\t0.0.0.0\t11434\t/usr/local/bin/ollama\tollama\t-",
                 f"S\ttcp\t0.0.0.0\t8000\t{py}\tpython3.11\t-",
                 f"S\ttcp\t127.0.0.1\t5601\t{node}\tnode\t-",
                 "S\ttcp\t0.0.0.0\t2379\t/usr/local/bin/etcd\tetcd\t-"])
        reach = {v: loads(f[v]["explanation"])["reachability"]["state"] for v in
                 ("FV-EXPOSURE-OLLAMA", "FV-EXPOSURE-VLLM", "FV-EXPOSURE-KIBANA", "FV-EXPOSURE-ETCD")}
        self.assertEqual(reach, {"FV-EXPOSURE-OLLAMA": "reachable", "FV-EXPOSURE-VLLM": "reachable",
                                 "FV-EXPOSURE-KIBANA": "unreachable", "FV-EXPOSURE-ETCD": "reachable"})
        self.assertEqual(f["FV-EXPOSURE-ETCD"]["verdict"], "possibly-affected")   # role-based users are not seen
