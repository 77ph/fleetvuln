"""CycloneDX SBOM import: purl parsing, Syft/Trivy-shaped documents, hostile input, end-to-end correlation."""
import json
import unittest

from helpers import HUMAN, TempDir, aff, load_fixtures, make_db, osv

from fleetvuln import inventory
from fleetvuln.correlate.runner import correlate
from fleetvuln.sbom import cyclonedx_to_manifest, parse_purl


def purl(path, version, qualifiers=""):
    """pkg:<path>@<version>[?qualifiers] (built, so that NEVRA-style versions are not read as e-mail addresses)."""
    return f"pkg:{path}" + "@" + version + (f"?{qualifiers}" if qualifiers else "")


def syft_debian_image():
    """Shaped like Syft output for a Debian 12 image with a Python app (fictitious versions where it matters)."""
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:00000000-0000-0000-0000-000000000001",
        "metadata": {"tools": {"components": [{"type": "application", "author": "anchore", "name": "syft",
                                               "version": "1.0.0"}]},
                     "component": {"type": "container", "name": "registry.example.internal/shop/api", "version": "sha256:abc"}},
        "components": [
            {"type": "operating-system", "name": "debian", "version": "12", "description": "Debian GNU/Linux 12 (bookworm)"},
            {"type": "library", "name": "libssl3", "version": "3.0.7-1+deb12u1",
             "purl": "pkg:deb/debian/libssl3@3.0.7-1%2Bdeb12u1?arch=amd64&upstream=openssl&distro=debian-12"},
            {"type": "library", "name": "openssh-client", "version": "1:9.2p1-2+deb12u2",
             "purl": "pkg:deb/debian/openssh-client@1%3A9.2p1-2%2Bdeb12u2?arch=amd64&upstream=openssh&distro=debian-12"},
            {"type": "library", "name": "zlib1g", "version": "1:1.2.13.dfsg-1",
             "purl": "pkg:deb/debian/zlib1g@1%3A1.2.13.dfsg-1?arch=amd64&upstream=zlib%401%3A1.2.13.dfsg-1&distro=debian-12"},
            {"type": "library", "name": "requests", "version": "2.30.0", "purl": "pkg:pypi/requests@2.30.0",
             "properties": [{"name": "syft:location:0:path", "value": "/usr/lib/python3/dist-packages/requests"}]},
            {"type": "library", "name": "left-pad", "version": "1.0.0", "purl": "pkg:npm/%40acme/left-pad@1.0.0"},
            {"type": "library", "name": "demo-lib", "version": "2.0.0", "purl": "pkg:maven/org.example/demo-lib@2.0.0"},
            {"type": "library", "name": "x/net", "version": "v0.1.0", "purl": "pkg:golang/golang.org/x/net@v0.1.0"},
            {"type": "application", "name": "nginx", "version": "1.24.0",
             "cpe": "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"},
            {"type": "application", "name": "mystery-tool", "version": "0.1"},
            {"type": "file", "name": "/etc/passwd"},
            {"type": "library", "name": "bundle", "version": "1",
             "components": [{"type": "library", "name": "inner", "version": "3.1", "purl": "pkg:pypi/inner@3.1"}]},
            # the same npm package twice at different versions (common in node_modules)
            {"type": "library", "name": "dup", "version": "1.0.0", "purl": "pkg:npm/dup@1.0.0"},
            {"type": "library", "name": "dup", "version": "2.0.0", "purl": "pkg:npm/dup@2.0.0"},
            {"type": "library", "name": "dup", "version": "2.0.0", "purl": "pkg:npm/dup@2.0.0"},
        ],
    }


def trivy_rocky_image():
    """Shaped like Trivy output for a Rocky Linux 9 image (source package in properties, epoch as a qualifier)."""
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "metadata": {"tools": {"components": [{"type": "application", "group": "aquasecurity", "name": "trivy"}]},
                     "component": {"type": "container", "name": "rockylinux:9"}},
        "components": [
            {"type": "operating-system", "name": "rocky", "version": "9.3"},
            {"type": "library", "name": "openssl-libs", "version": "3.0.7-25.el9_3",
             "purl": purl("rpm/rocky/openssl-libs", "3.0.7-25.el9_3", "arch=x86_64&epoch=1&distro=rocky-9.3"),
             "properties": [{"name": "aquasecurity:trivy:SrcName", "value": "openssl"},
                            {"name": "aquasecurity:trivy:SrcVersion", "value": "3.0.7"},
                            {"name": "aquasecurity:trivy:SrcRelease", "value": "25.el9_3"},
                            {"name": "aquasecurity:trivy:SrcEpoch", "value": "1"}]},
        ],
    }


class PurlTest(unittest.TestCase):
    def test_parse(self):
        p = parse_purl("pkg:deb/debian/libssl3@3.0.7-1%2Bdeb12u1?arch=amd64&upstream=openssl#sub/dir")
        self.assertEqual((p["type"], p["namespace"], p["name"], p["version"]), ("deb", "debian", "libssl3", "3.0.7-1+deb12u1"))
        self.assertEqual(p["qualifiers"], {"arch": "amd64", "upstream": "openssl"})
        self.assertEqual(p["subpath"], "sub/dir")
        p = parse_purl("pkg:npm/%40acme/left-pad@1.0.0")
        self.assertEqual((p["namespace"], p["name"]), ("@acme", "left-pad"))
        p = parse_purl("pkg:golang/golang.org/x/net@v0.1.0")
        self.assertEqual((p["namespace"], p["name"]), ("golang.org/x", "net"))
        for bad in (None, 5, "", "pkg:", "pkg:deb", "npm/x@1", "pkg:" + "a/" * 2000):
            self.assertIsNone(parse_purl(bad), bad)


class MappingTest(unittest.TestCase):
    def test_syft_debian_image(self):
        m = inventory.validate_manifest(cyclonedx_to_manifest(syft_debian_image(), 1000))
        self.assertEqual((m["os"]["id"], m["os"]["version_id"]), ("debian", "12"))
        self.assertEqual(m["facts"]["container"], "1")
        self.assertEqual(m["facts"]["sbom_tool"], "syft")
        self.assertTrue(m["origin"].startswith("sbom:registry.example.internal/shop/api"))
        by = {(c["class"], c.get("ecosystem", ""), c["name"], c.get("version")): c for c in m["components"]}
        ssl = by[("package", "", "libssl3", "3.0.7-1+deb12u1")]
        self.assertEqual((ssl["pkg_type"], ssl["source_name"], ssl["source_version"], ssl["arch"]),
                         ("deb", "openssl", "3.0.7-1+deb12u1", "amd64"))
        z = by[("package", "", "zlib1g", "1:1.2.13.dfsg-1")]
        self.assertEqual((z["source_name"], z["source_version"]), ("zlib", "1:1.2.13.dfsg-1"))
        self.assertEqual(by[("ecosystem", "PyPI", "requests", "2.30.0")]["path"], "/usr/lib/python3/dist-packages/requests")
        self.assertIn(("ecosystem", "npm", "@acme/left-pad", "1.0.0"), by)
        self.assertIn(("ecosystem", "Maven", "org.example:demo-lib", "2.0.0"), by)
        self.assertIn(("ecosystem", "Go", "golang.org/x/net", "v0.1.0"), by)
        self.assertIn(("ecosystem", "PyPI", "inner", "3.1"), by)  # nested
        self.assertEqual(by[("source-build", "", "nginx", "1.24.0")]["cpe"], "f5:nginx")
        self.assertNotIn("cpe", by[("source-build", "", "mystery-tool", "0.1")])
        self.assertFalse(any(c["name"] == "/etc/passwd" for c in m["components"]))  # files are not components
        dups = [c for c in m["components"] if c["name"] == "dup"]
        self.assertEqual(sorted(c["version"] for c in dups), ["1.0.0", "2.0.0"])  # both versions, listed once each
        self.assertEqual(len({inventory.component_key(c) for c in dups}), 2)

    def test_trivy_rocky_rpm(self):
        m = cyclonedx_to_manifest(trivy_rocky_image(), 1000)
        c = m["components"][0]
        self.assertEqual((c["pkg_type"], c["name"], c["version"], c["source_name"], c["source_version"]),
                         ("rpm", "openssl-libs", "1:3.0.7-25.el9_3", "openssl", "1:3.0.7-25.el9_3"))
        self.assertEqual((m["os"]["id"], m["os"]["version_id"]), ("rocky", "9.3"))

    def test_os_from_distro_qualifier_and_missing_os(self):
        d = syft_debian_image()
        d["components"] = [c for c in d["components"] if c.get("type") != "operating-system"]
        m = cyclonedx_to_manifest(d, 1000)
        self.assertEqual((m["os"]["id"], m["os"]["version_id"]), ("debian", "12"))
        m = cyclonedx_to_manifest({"bomFormat": "CycloneDX", "components": [
            {"type": "library", "name": "x", "version": "1", "purl": "pkg:pypi/x@1"}]}, 1000)
        self.assertNotIn("os", m)
        self.assertTrue(any("no operating system" in w for w in m["warnings"]))


class HostileSBOMTest(unittest.TestCase):
    def parse(self, doc):
        return inventory.parse_inventory_text(json.dumps(doc))

    def test_limits_and_types(self):
        with self.assertRaises(inventory.InventoryError):
            self.parse({"bomFormat": "CycloneDX", "components": [{"type": "library", "name": f"p{i}"}
                                                                  for i in range(inventory.MAX_COMPONENTS + 1)]})
        deep = {"type": "library", "name": "leaf", "version": "1"}
        for i in range(200):
            deep = {"type": "library", "name": f"n{i}", "components": [deep]}
        m = self.parse({"bomFormat": "CycloneDX", "components": [deep]})  # depth-capped, no recursion error
        self.assertLessEqual(len(m["components"]), 20)
        junk = {"bomFormat": "CycloneDX", "metadata": "x", "components": [
            1, "s", None, {"type": 5, "name": ["x"], "purl": {"a": 1}, "properties": "p", "evidence": [1]},
            {"type": "library", "name": "ok\x00\x1b[31m", "version": "1" * 100000, "purl": "pkg:pypi/ok@1"}]}
        m = self.parse(junk)
        self.assertEqual(len(m["components"]), 1)
        self.assertNotIn("\x1b", json.dumps(m))
        self.assertLessEqual(len(m["components"][0]["version"]), inventory.MAX_FIELD)
        with self.assertRaises(inventory.InventoryError):
            self.parse({"bomFormat": "CycloneDX", "components": [{"type": "operating-system", "name": "debian",
                                                                   "version": {"x": 1}}]})


class EndToEndTest(unittest.TestCase):
    def test_sbom_findings_and_replace_by_origin(self):
        from fleetvuln.feeds.base import Fetcher
        from fleetvuln.feeds.osv import OSVSource
        with TempDir() as tmp:
            db = make_db(tmp)
            load_fixtures(db, tmp)
            o = OSVSource(db, {"store_all_releases": True}, Fetcher(offline=True), tmp)
            o.import_record(osv("PYSEC-2099-1", ["CVE-2099-0101"], [aff("PyPI", "requests", "2.31.0")]))
            o.import_record(osv("GHSA-2099-npm1", ["CVE-2099-0102"], [aff("npm", "@acme/left-pad", "1.0.1")]))
            with db.tx() as c:
                c.execute("INSERT OR IGNORE INTO ecosystem_stats(ecosystem, records) VALUES('PyPI', 1), ('npm', 1)")
            res = inventory.ingest_text(db, json.dumps(syft_debian_image()), HUMAN, host_id="shop-api")
            self.assertEqual(res["host_id"], "shop-api")
            host = db.one("SELECT kind, os_id, kernel_release FROM hosts WHERE id='shop-api'")
            self.assertEqual((host["os_id"], host["kind"]), ("debian", "image"))
            self.assertFalse(host["kernel_release"])  # an image has no running kernel
            correlate(db, log=lambda m: None)
            f = {(r["vuln_id"], r["verdict"]) for r in db.q("SELECT vuln_id, verdict FROM findings WHERE host_id='shop-api'")}
            self.assertIn(("CVE-2099-0001", "affected"), f)   # libssl3 deb12u1 < deb12u5 (Debian advisory)
            self.assertIn(("CVE-2099-0006", "affected"), f)   # zlib, unfixed in the distro
            self.assertIn(("CVE-2099-0101", "affected"), f)   # PyPI requests < 2.31.0
            self.assertIn(("CVE-2099-0102", "affected"), f)   # npm scoped package
            # the collector's components and an SBOM's do not replace each other; the same SBOM again replaces itself
            n1 = db.one("SELECT COUNT(*) AS n FROM components WHERE host_id='shop-api'")["n"]
            inventory.ingest(db, {"host": {}, "components": [{"class": "source-build", "name": "extra-tool",
                                                               "version": "1"}]}, HUMAN, host_id="shop-api",
                             origin="manifest")
            inventory.ingest_text(db, json.dumps(syft_debian_image()), HUMAN, host_id="shop-api")
            self.assertEqual(db.one("SELECT COUNT(*) AS n FROM components WHERE host_id='shop-api'")["n"], n1 + 1)


class PushSBOMTest(unittest.TestCase):
    def test_inventory_token_sbom_does_not_replace_collector(self):
        import http.client
        import threading
        from test_api import FAKE_DEBIAN_OUTPUT
        from fleetvuln import auth
        from fleetvuln.api.server import make_server
        from fleetvuln.db import SYSTEM
        with TempDir() as tmp:
            db = make_db(tmp)
            tok = auth.create_token(db, "push", ["inventory"], "system", SYSTEM, host="legacy-app")
            srv = make_server(db, tmp, "127.0.0.1:0")
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                def push(body, ctype):
                    c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=30)
                    c.request("POST", "/api/v1/inventory", body=body,
                              headers={"Authorization": f"Bearer {tok}", "Content-Type": ctype})
                    r = c.getresponse()
                    out = (r.status, json.loads(r.read()))
                    c.close()
                    return out
                self.assertEqual(push(FAKE_DEBIAN_OUTPUT, "text/plain")[0], 200)
                n_coll = db.one("SELECT COUNT(*) AS n FROM components WHERE host_id='legacy-app'")["n"]
                st, res = push(json.dumps(syft_debian_image()), "application/json")
                self.assertEqual(st, 200, res)
                n_all = db.one("SELECT COUNT(*) AS n FROM components WHERE host_id='legacy-app'")["n"]
                self.assertGreater(n_all, n_coll)  # the collector's components are still there
                self.assertEqual(push(FAKE_DEBIAN_OUTPUT, "text/plain")[0], 200)
                self.assertEqual(db.one("SELECT COUNT(*) AS n FROM components WHERE host_id='legacy-app'")["n"], n_all)
                # an inventory token cannot make a host an image
                self.assertEqual(db.one("SELECT kind FROM hosts WHERE id='legacy-app'")["kind"], "host")
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
