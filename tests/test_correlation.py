"""Correlation and lifecycle: acceptance criteria 2 and 5, plus the legacy cases."""
import json
import sqlite3
import unittest

from helpers import AI, HUMAN, TempDir, deb, load_fixtures, make_db, rpm

from fleetvuln import inventory
from fleetvuln.correlate.runner import correlate
from fleetvuln.findings import Findings, LifecycleError


def find(db, host, vuln, comp_like=""):
    return db.q("SELECT * FROM findings WHERE host_id=? AND vuln_id=? AND component_key LIKE ?",
                (host, vuln, f"%{comp_like}%"))


class Base(unittest.TestCase):
    def setUp(self):
        self._td = TempDir()
        self.tmp = self._td.__enter__()
        self.db = make_db(self.tmp)
        load_fixtures(self.db, self.tmp)

    def tearDown(self):
        self._td.__exit__()

    def host(self, hid, os_id, ver, comps, kernel=None, **hostkw):
        m = {"host": {"hostname": hid, "machine_id": "mid-" + hid, **hostkw}, "os": {"id": os_id, "version_id": ver},
             "components": comps, "kernel": kernel or {}}
        return inventory.ingest(self.db, m, AI)


class TestFalseNegativeGuard(Base):
    """Acceptance 2: a self-built component with an upstream CVE is flagged although no distro package
    matches it, and a distro-backport-patched package is NOT flagged."""

    def test_backport_and_source_build(self):
        self.host("web1", "debian", "12", [
            deb("libssl3", "3.0.7-1+deb12u9", "openssl"),  # backport-patched (fixed in deb12u5)
            {"class": "source-build", "name": "openssl", "version": "3.0.7", "path": "/usr/local/ssl",
             "detection": "binary probe"},
        ])
        correlate(self.db)
        self.assertEqual(find(self.db, "web1", "CVE-2099-0001", "package"), [], "backport-patched package must not be flagged")
        src = find(self.db, "web1", "CVE-2099-0001", "source-build")
        self.assertEqual(len(src), 1)
        f = src[0]
        self.assertEqual(f["verdict"], "affected")
        self.assertEqual(f["fix_version"], "3.0.8")
        ex = json.loads(f["explanation"])
        self.assertEqual(ex["strategy"], "upstream")
        self.assertTrue(any("distribution patches cannot remediate" in n for n in ex["notes"]))
        self.assertEqual(json.loads(f["remediation"])["action"], "rebuild-or-upgrade-upstream")

    def test_unpatched_package_flagged_with_distro_fix(self):
        self.host("web2", "debian", "12", [deb("libssl3", "3.0.7-1+deb12u2", "openssl")])
        correlate(self.db)
        f = find(self.db, "web2", "CVE-2099-0001")[0]
        self.assertEqual(f["verdict"], "affected")
        self.assertEqual(f["fix_version"], "3.0.7-1+deb12u5")
        self.assertEqual(json.loads(f["explanation"])["rule"], "distro fixed-in comparison (backport-aware)")

    def test_other_package_formats(self):
        self.host("alp", "alpine", "3.20.3", [{"class": "package", "pkg_type": "apk", "name": "libssl3",
                                                "version": "3.3.2-r0", "source_name": "openssl", "source_version": "3.3.2-r0"}])
        self.host("rocky", "rocky", "9.4", [rpm("openssl", "1:3.0.7-27.el9")])
        self.host("rocky-ok", "rocky", "9.4", [rpm("openssl", "1:3.0.7-28.el9_4")])
        correlate(self.db)
        self.assertEqual(find(self.db, "alp", "CVE-2099-0001")[0]["fix_version"], "3.3.2-r1")
        self.assertEqual(find(self.db, "rocky", "CVE-2099-0001")[0]["verdict"], "affected")
        self.assertEqual(find(self.db, "rocky-ok", "CVE-2099-0001"), [])

    def test_distro_lists_other_release_only(self):
        # Debian 13 has a row for CVE-2099-0002 and Debian 12 too; a Debian 13 host at the fixed version is clean,
        # and an *unfixed* distro package shows 'no fix available'
        self.host("zl", "debian", "12", [deb("zlib1g", "1:1.2.13.dfsg-1", "zlib")])
        correlate(self.db)
        f = find(self.db, "zl", "CVE-2099-0006")[0]
        self.assertEqual(f["verdict"], "affected")
        self.assertEqual(json.loads(f["remediation"])["action"], "no-fix-available")


    def test_distro_unimportant_is_capped_by_policy(self):
        from fleetvuln.feeds.base import Fetcher
        from fleetvuln.feeds.osv import OSVSource
        from helpers import aff, nvd_cve, osv
        rec = osv("DEBIAN-CVE-2099-0100", ["CVE-2099-0100"], [aff("Debian:12", "glibc")])
        rec["affected"][0]["ecosystem_specific"] = {"urgency": "unimportant"}
        OSVSource(self.db, {"store_all_releases": True}, Fetcher(offline=True), self.tmp).import_record(rec)
        from fleetvuln.feeds.nvd import NVDSource
        NVDSource(self.db, {}, Fetcher(offline=True), self.tmp).import_page(nvd_cve("CVE-2099-0100", "Test glibc.", 9.8))
        self.host("g", "debian", "12", [deb("libc6", "2.36-9+deb12u9", "glibc")])
        correlate(self.db)
        f = find(self.db, "g", "CVE-2099-0100")[0]
        self.assertEqual(f["severity"], "critical")
        self.assertEqual(f["effective_severity"], "low")
        self.assertEqual(f["priority"], "below-threshold")


class TestLegacy(Base):
    def test_eol_without_distro_feed(self):
        # CentOS 6: no advisory source covers it -> upstream comparison, graded
        h = self.host("c6", "centos", "6.10", [rpm("openssl", "1.0.1e-58.el6_10")])
        self.assertTrue(h["eol"])
        correlate(self.db)
        old = find(self.db, "c6", "CVE-2014-99999")[0]
        self.assertEqual(old["verdict"], "possibly-affected", "a vendor backport may exist for pre-EOL CVEs")
        new = find(self.db, "c6", "CVE-2099-0005")[0]
        self.assertEqual(new["verdict"], "affected", "after EOL no vendor fix can exist")
        self.assertIn("EOL", json.loads(new["explanation"])["rule"])

    def test_cna_only_and_keyword_fallback(self):
        self.host("lb", "debian", "12", [
            {"class": "source-build", "name": "nginx", "version": "1.24.0", "path": "/opt/nginx/sbin/nginx"},
            {"class": "source-build", "name": "haproxy", "version": "2.8.1", "path": "/usr/local/sbin/haproxy"},
            {"class": "source-build", "name": "mystery-daemon", "version": "", "path": "/opt/x/bin/mysteryd"},
        ])
        correlate(self.db)
        n = find(self.db, "lb", "CVE-2099-0003")[0]
        self.assertEqual(n["verdict"], "affected")
        self.assertIn("CNA", json.loads(n["explanation"])["rule"])
        hp = find(self.db, "lb", "CVE-2099-0007")[0]
        self.assertEqual(hp["verdict"], "possibly-affected")
        from fleetvuln.briefing import coverage
        cov = coverage(self.db)
        self.assertTrue(any(c["name"] == "mystery-daemon" for c in cov["unidentified_components"]))
        self.assertTrue(cov["versionless_components"])

    def test_running_kernel_and_reboot(self):
        pk = [deb("linux-image-6.1.0-26-amd64", "6.1.112-1", "linux-signed-amd64", "6.1.112+1"),
              deb("linux-image-6.1.0-28-amd64", "6.1.119-1", "linux-signed-amd64", "6.1.119+1"),
              deb("linux-libc-dev", "6.1.119-1", "linux")]
        self.host("k1", "debian", "12", pk, kernel={"release": "6.1.0-26-amd64", "version": "#1 SMP Debian 6.1.112-1"})
        correlate(self.db)
        fs = find(self.db, "k1", "CVE-2099-0004")
        self.assertEqual(len(fs), 1, "only the running kernel is a finding, not headers/installed images")
        f = fs[0]
        self.assertEqual(f["component_key"], "kernel:running")
        self.assertEqual(f["verdict"], "affected")
        self.assertEqual(json.loads(f["remediation"])["action"], "reboot")
        # after the reboot the finding is remediated and closed automatically
        self.host("k1", "debian", "12", pk, kernel={"release": "6.1.0-28-amd64", "version": "#1 SMP Debian 6.1.119-1"})
        correlate(self.db)
        f = self.db.one("SELECT * FROM findings WHERE id=?", (f["id"],))
        self.assertEqual(f["state"], "closed")

    def test_custom_kernel_is_upstream(self):
        self.host("k2", "debian", "12", [], kernel={"release": "6.0.9-custom", "version": "#3 SMP"})
        correlate(self.db)
        f = find(self.db, "k2", "CVE-2099-0004")[0]
        self.assertEqual(json.loads(f["explanation"])["strategy"], "upstream")

    def test_stale_inventory_is_unknown(self):
        self.host("st", "debian", "12", [deb("libssl3", "3.0.7-1+deb12u2", "openssl")])
        with self.db.tx() as c:
            c.execute("UPDATE hosts SET last_inventory_at='2000-01-01T00:00:00Z' WHERE id='st'")
        correlate(self.db)
        f = find(self.db, "st", "CVE-2099-0001")[0]
        self.assertEqual(f["verdict"], "unknown")
        self.assertEqual(json.loads(f["explanation"])["basis_verdict"], "affected")
        from fleetvuln.briefing import coverage
        self.assertTrue(coverage(self.db)["stale_inventory"])


    def test_packaged_binary_rebuilt_in_place_with_vendored_openssl(self):
        """Pilot finding (synthetic): a package-owned nginx was rebuilt in place.  The package database
        says 1.22.1; the binary says 1.29.9 and embeds OpenSSL 3.3.1 (--with-openssl).  Expect: no
        findings from the stale package version (FP), the vendored OpenSSL is checked (FN)."""
        from fleetvuln.briefing import coverage
        out = "\n".join([
            "#fleetvuln-inventory 1",
            "M\tmachine_id\tmid-rebuilt", "M\thostname\trebuilt.example.internal",
            "M\tos.id\tdebian", "M\tos.version_id\t12",
            "P\tdeb\tnginx\t1.22.1-9\t\tamd64",
            "P\tdeb\tlibssl3\t3.0.7-1+deb12u9\topenssl\tamd64",
            "P\tdeb\topenssh-server\t1:9.2p1-2+deb12u3\topenssh\tamd64",
            "P\tdeb\tbash\t5.2.15-2+b7\t\tamd64",
            "B\tnginx\t/usr/sbin/nginx\tnginx-core, nginx\tnginx version: nginx/1.29.9 || built by gcc 12.2.0 || "
            "built with OpenSSL 3.3.1 4 Jun 2024 || TLS SNI support enabled || configure arguments: --prefix=/usr "
            "--with-openssl=/tmp/build/openssl-3.3.1",
            "B\tsshd\t/usr/sbin/sshd\topenssh-server\tOpenSSH_9.2p1 Debian-2+deb12u3, OpenSSL 3.0.15 3 Sep 2024",
            "B\tbash\t/usr/bin/bash\tbash\tGNU bash, version 5.2.15(1)-release (x86_64-pc-linux-gnu)",
        ]) + "\n"
        inventory.ingest_text(self.db, out, AI, host_id="rebuilt")
        comps = {(c["class"], c["name"]): c for c in self.db.q("SELECT * FROM components WHERE host_id='rebuilt'")}
        self.assertIn(("source-build", "nginx"), comps)
        self.assertEqual(comps[("source-build", "nginx")]["version"], "1.29.9")
        self.assertIn(("source-build", "openssl"), comps, "vendored OpenSSL must become a component")
        self.assertEqual(comps[("source-build", "openssl")]["version"], "3.3.1")
        self.assertNotIn(("source-build", "openssh"), comps, "matching packaged sshd is not drift")
        self.assertNotIn(("source-build", "bash"), comps, "5.2.15 vs package 5.2.15 is not drift")
        correlate(self.db)
        self.assertEqual(find(self.db, "rebuilt", "CVE-2099-0003"), [],
                         "nginx 1.29.9 is fixed; the stale package version must not produce a finding")
        emb = find(self.db, "rebuilt", "CVE-2099-0008")
        self.assertEqual(len(emb), 1)
        self.assertEqual(emb[0]["verdict"], "affected")
        self.assertEqual(emb[0]["fix_version"], "3.3.3")
        self.assertEqual(json.loads(emb[0]["remediation"])["action"], "rebuild-or-upgrade-upstream")
        kinds = sorted(d["kind"] for d in coverage(self.db)["package_binary_drift"])
        self.assertEqual(kinds, ["rebuilt-in-place", "vendored-static-library"])

    def test_binary_reporting_older_version_is_packaging_not_rebuild(self):
        """Pilot finding (synthetic): a stock packaged binary whose --version string is older than its
        package's (pre-release snapshot packaging, distro security patches).  Not a rebuild: the package
        verdict and its backports must stay authoritative; the mismatch is only informational."""
        from fleetvuln.briefing import coverage
        from fleetvuln.inventory import probe_components
        pk = [{"class": "package", "pkg_type": "deb", "name": "xz-utils", "source_name": "xz-utils",
               "version": "4.9.1beta+20990101-2+esm2"}]
        got = probe_components({"probe": "xz", "path": "/usr/bin/xz", "owner": "xz-utils",
                                "output": "xz (XZ Utils) 4.9.0beta || liblzma 4.9.0beta"}, pk)
        self.assertEqual(got, [], "an older self-report is packaging, not a rebuild")
        self.assertNotIn("superseded_by_binary", pk[0]["extra"])
        self.assertEqual(pk[0]["extra"]["binary_version_mismatch"]["binary_version"], "4.9.0beta",
                         "pre-release tag must be kept")
        out = "\n".join(["#fleetvuln-inventory 1", "M\tmachine_id\tmid-snap", "M\tos.id\tdebian",
                          "M\tos.version_id\t12", "P\tdeb\txz-utils\t4.9.1beta+20990101-2+esm2\t\tamd64",
                          "B\txz\t/usr/bin/xz\txz-utils\txz (XZ Utils) 4.9.0beta || liblzma 4.9.0beta"]) + "\n"
        inventory.ingest_text(self.db, out, AI, host_id="snap")
        self.assertEqual(self.db.one("SELECT COUNT(*) n FROM components WHERE host_id='snap' AND class='source-build'")["n"], 0)
        kinds = [d["kind"] for d in coverage(self.db)["package_binary_drift"] if d["host"] == "snap"]
        self.assertEqual(kinds, ["binary-version-differs-within-packaging"])

    def test_rebuild_detected_later_closes_stale_package_findings(self):
        """The package version produced findings; a later collection reveals the binary was rebuilt
        with a fixed release: the package's stale findings must close."""
        base = ["#fleetvuln-inventory 1", "M\tmachine_id\tmid-later", "M\tos.id\tdebian", "M\tos.version_id\t12",
                "P\tdeb\tnginx\t1.22.1-9\t\tamd64"]
        inventory.ingest_text(self.db, "\n".join(base) + "\n", AI, host_id="later")
        correlate(self.db)
        before = [f for f in find(self.db, "later", "CVE-2099-0003") if f["component_key"].startswith("package:")]
        self.assertEqual(len(before), 1, "package version 1.22.1 is in the vulnerable range")
        self.assertIn(before[0]["state"], ("new", "triaged"))
        probe = "B\tnginx\t/usr/sbin/nginx\tnginx\tnginx version: nginx/1.29.9 || configure arguments: --prefix=/usr"
        inventory.ingest_text(self.db, "\n".join(base + [probe]) + "\n", AI, host_id="later")
        correlate(self.db)
        after = self.db.one("SELECT * FROM findings WHERE id=?", (before[0]["id"],))
        self.assertIn(after["state"], ("remediated", "closed"), "stale package finding must close")
        self.assertEqual(find(self.db, "later", "CVE-2099-0003", "source-build"), [], "1.29.9 is fixed")

    def test_distro_version_strings_are_not_drift(self):
        from fleetvuln.inventory import probe_components
        pk = [{"class": "package", "pkg_type": "deb", "name": "bash", "version": "5.1-6ubuntu1.1"},
              {"class": "package", "pkg_type": "rpm", "name": "openssh-server", "version": "8.7p1-38.el9_4.1"},
              {"class": "package", "pkg_type": "apk", "name": "nginx", "version": "1.26.2-r0"}]
        self.assertEqual(probe_components({"probe": "bash", "path": "/bin/bash", "owner": "bash",
                                           "output": "GNU bash, version 5.1.16(1)-release"}, pk), [])
        self.assertEqual(probe_components({"probe": "sshd", "path": "/usr/sbin/sshd",
                                           "owner": "openssh-server-8.7p1-38.el9_4.1.x86_64",
                                           "output": "OpenSSH_8.7p1, OpenSSL 3.0.7 1 Nov 2022"}, pk), [])
        self.assertEqual(probe_components({"probe": "nginx", "path": "/usr/sbin/nginx", "owner": "nginx-1.26.2-r0",
                                           "output": "nginx version: nginx/1.26.2 || built with OpenSSL 3.3.1 "
                                                     "(running with OpenSSL 3.3.2)"}, pk), [],
                         "a dynamically linked distro OpenSSL is not vendored")
        xz = [{"class": "package", "pkg_type": "deb", "name": "xz-utils", "source_name": "xz-utils",
               "version": "5.6.1+really5.4.5-1ubuntu0.2"}]
        self.assertEqual(probe_components({"probe": "xz", "path": "/usr/bin/xz", "owner": "xz-utils",
                                           "output": "xz (XZ Utils) 5.4.5 || liblzma 5.4.5"}, xz), [],
                         "Debian '+really' revert version is not drift")
        app = [{"class": "package", "pkg_type": "deb", "name": "vendor-cli", "source_name": "vendor-cli",
                "version": "2.70.0-1"}]
        got = probe_components({"probe": "python3", "path": "/opt/vendor/bin/python3", "owner": "vendor-cli",
                                "output": "Python 3.13.11"}, app)
        self.assertEqual([(c["name"], c["version"]) for c in got], [("python", "3.13.11")])
        self.assertEqual(got[0]["extra"]["bundled_in_package"], "vendor-cli")
        self.assertNotIn("superseded_by_binary", app[0].get("extra", {}), "the other product's package stays evaluated")
        sh = [{"class": "package", "pkg_type": "deb", "name": "bash", "source_name": "bash", "version": "4.9.10-2ubuntu1.3"}]
        self.assertEqual(probe_components({"probe": "bash", "path": "/bin/bash", "owner": "bash",
                                           "output": "GNU bash, version 4.9.12(1)-release"}, sh), [],
                         "distro-shipped upstream patch level (same major.minor) is not a rebuild")
        self.assertNotIn("superseded_by_binary", sh[0]["extra"])
        self.assertIn("binary_version_mismatch", sh[0]["extra"])

class TestLifecycle(Base):
    def setUp(self):
        super().setUp()
        self.host("h", "debian", "12", [deb("openssh-server", "1:9.2p1-2+deb12u2", "openssh"),
                                        deb("libssl3", "3.0.7-1+deb12u2", "openssl")], labels={"exposure": "internet"})
        with self.db.tx() as c:
            c.execute("UPDATE hosts SET labels=? WHERE id='h'", (json.dumps({"exposure": "internet"}),))
        correlate(self.db)
        self.fs = Findings(self.db)
        self.ssh = find(self.db, "h", "CVE-2099-0002")[0]
        self.ssl = find(self.db, "h", "CVE-2099-0001")[0]

    def test_policy_priority_and_escalation(self):
        self.assertEqual(self.ssh["priority"], "P1", "KEV + affected -> P1 per default policy")
        esc = self.db.q("SELECT * FROM escalations WHERE finding_id=?", (self.ssh["id"],))
        self.assertEqual(len(esc), 1)
        correlate(self.db)  # repeated cycles never duplicate escalations
        self.assertEqual(len(self.db.q("SELECT * FROM escalations WHERE finding_id=?", (self.ssh["id"],))), 1)

    def test_triage_requires_rationale(self):
        with self.assertRaises(LifecycleError):
            self.fs.triage(AI, self.ssl["id"], "not-applicable", {"checks": [], "conclusion": "nothing found"})
        f = self.fs.triage(AI, self.ssl["id"], "not-applicable", {"checks": [
            {"check": "is libssl loaded by any service", "result": "no", "evidence": "lsof | grep libssl: none"}],
            "conclusion": "library installed but unused"})
        self.assertEqual(f["state"], "triaged")
        self.fs.transition(AI, self.ssl["id"], "closed", "not applicable")
        # later it turns out it mattered: reopen as a miss; the original reasoning is retained in the audit trail
        f = self.fs.reopen(HUMAN, self.ssl["id"], "service X dlopens libssl at runtime", miss=True)
        self.assertEqual(f["state"], "new")
        self.assertTrue(f["miss"])
        trail = self.db.q("SELECT * FROM audit WHERE object_type='finding' AND object_id=? AND action='finding.reopen'",
                          (str(self.ssl["id"]),))
        self.assertIn("library installed but unused", trail[0]["before"])

    def test_state_machine(self):
        with self.assertRaises(LifecycleError):
            self.fs.transition(AI, self.ssl["id"], "closed", "skip ahead")
        with self.assertRaises(LifecycleError):
            self.fs.transition(AI, self.ssl["id"], "triaged", "")
        f = self.fs.transition(AI, self.ssl["id"], "deferred", "waiting for maintenance window")
        self.assertIsNotNone(f["review_at"], "deferred carries a review date")
        f = self.fs.transition(HUMAN, self.ssl["id"], "closed", "override", force=True)
        self.assertEqual(f["state"], "closed")

    def test_ai_cannot_accept_risk_on_high_priority(self):
        with self.assertRaises(LifecycleError) as cm:
            self.fs.transition(AI, self.ssh["id"], "accepted-risk", "meh")
        self.assertEqual(cm.exception.code, "human_required")
        f = self.fs.transition(HUMAN, self.ssh["id"], "accepted-risk", "compensating controls", review_at="2099-01-01")
        self.assertEqual(f["state"], "accepted-risk")

    def test_mitigation_interim_then_remediation(self):
        m = self.fs.add_mitigation(AI, "sshd LoginGraceTime 0", "config", "documented workaround for the race",
                                   {"vulns": ["CVE-2099-0002"], "hosts": ["h"]}, "not-exploitable")
        f = self.db.one("SELECT * FROM findings WHERE id=?", (self.ssh["id"],))
        self.assertEqual(f["state"], "mitigated")
        self.assertEqual(f["effective_severity"], "none")
        self.assertEqual(f["severity"], "high", "the underlying finding is kept")
        # retiring the mitigation returns the finding to work
        self.fs.retire_mitigation(AI, m["id"], "config reverted")
        f = self.db.one("SELECT * FROM findings WHERE id=?", (self.ssh["id"],))
        self.assertEqual(f["state"], "action-decided")
        # package upgraded -> remediated and closed by re-correlation, with evidence
        self.host("h", "debian", "12", [deb("openssh-server", "1:9.2p1-2+deb12u3", "openssh"),
                                        deb("libssl3", "3.0.7-1+deb12u2", "openssl")])
        correlate(self.db, since_seq=0)
        f = self.db.one("SELECT * FROM findings WHERE id=?", (self.ssh["id"],))
        self.assertEqual(f["state"], "closed")
        reasons = [r["reason"] for r in self.db.q("SELECT reason FROM audit WHERE object_id=? AND action='finding.state'",
                                                  (str(self.ssh["id"]),))]
        self.assertTrue(any("1:9.2p1-2+deb12u3" in (r or "") for r in reasons))

    def test_audit_is_append_only(self):
        with self.assertRaises(sqlite3.DatabaseError):
            with self.db.tx() as c:
                c.execute("UPDATE audit SET actor='x'")
        with self.assertRaises(sqlite3.DatabaseError):
            with self.db.tx() as c:
                c.execute("DELETE FROM audit")

    def test_deterministic(self):
        before = [(r["id"], r["explanation"]) for r in self.db.q("SELECT id, explanation FROM findings ORDER BY id")]
        correlate(self.db)
        after = [(r["id"], r["explanation"]) for r in self.db.q("SELECT id, explanation FROM findings ORDER BY id")]
        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()


class TestUnboundedMatchNoise(Base):
    def test_old_unbounded_cpe_matches_are_capped_recent_ones_are_not(self):
        """Pilot finding (synthetic): a current source build matched only by a CPE without any version
        bounds collects decades-old CVEs as possibly-affected.  Old unbounded matches are kept but capped
        below threshold; a recent unbounded match keeps its priority."""
        from datetime import datetime, timezone
        from fleetvuln.feeds.base import Fetcher
        from fleetvuln.feeds.nvd import NVDSource
        from helpers import nvd_cve
        cpe = [{"criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"}]
        today = datetime.now(timezone.utc).strftime("%Y-%m-%dT00:00:00.000")
        n = NVDSource(self.db, {}, Fetcher(offline=True), self.tmp)
        n.import_page(nvd_cve("CVE-2099-0101", "Test ancient PHP flaw.", 9.8, cpes=cpe, published="2001-03-01T00:00:00.000"))
        n.import_page(nvd_cve("CVE-2099-0102", "Test recent PHP flaw.", 9.8, cpes=cpe, published=today))
        self.host("app", "debian", "12", [{"class": "source-build", "name": "php", "version": "8.9.1",
                                           "path": "/opt/php/bin/php", "detection": "binary probe"}])
        correlate(self.db)
        old = find(self.db, "app", "CVE-2099-0101")[0]
        new = find(self.db, "app", "CVE-2099-0102")[0]
        self.assertEqual(old["verdict"], "possibly-affected", "kept and queryable")
        self.assertEqual(old["effective_severity"], "low")
        self.assertEqual(old["priority"], "below-threshold")
        self.assertEqual(json.loads(old["explanation"])["weak_evidence"], "unbounded")
        self.assertEqual(new["verdict"], "possibly-affected")
        self.assertEqual(new["effective_severity"], "critical")
        self.assertNotEqual(new["priority"], "below-threshold")

    def test_keyword_fallback_needs_product_as_subject(self):
        """Pilot finding (synthetic): an unanalysed CVE in some other product whose description merely
        lists 'openssl' among tools it can be tricked into running must not match an OpenSSL build."""
        from datetime import datetime, timezone
        from fleetvuln.feeds.base import Fetcher
        from fleetvuln.feeds.nvd import NVDSource
        from helpers import nvd_cve
        today = datetime.now(timezone.utc).strftime("%Y-%m-%dT00:00:00.000")
        n = NVDSource(self.db, {}, Fetcher(offline=True), self.tmp)
        n.import_page(nvd_cve("CVE-2099-0103", "ExampleAgent through commit abc123 lets prompt-injected agents run "
                              "binaries like dd, nc, perl or openssl through an unsandboxed shell.", 8.8, published=today))
        n.import_page(nvd_cve("CVE-2099-0104", "A flaw in OpenSSL before 9.9.9 allows a crafted handshake to crash.",
                              7.5, published=today))
        self.host("tls", "debian", "12", [{"class": "source-build", "name": "openssl", "version": "9.1.0",
                                           "path": "/opt/ssl/bin/openssl", "detection": "binary probe"}])
        correlate(self.db)
        self.assertEqual(find(self.db, "tls", "CVE-2099-0103"), [], "incidental mention is not a match")
        hit = find(self.db, "tls", "CVE-2099-0104")
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0]["verdict"], "possibly-affected")


class TestWithdrawnVsRemediated(Base):
    def test_rule_or_data_change_is_withdrawn_not_remediated(self):
        """A finding that disappears while the component is unchanged was a correction, not a fix:
        it closes as not-applicable and counts as 'withdrawn'; an upgrade counts as 'remediated'."""
        from fleetvuln.feeds.base import Fetcher
        from fleetvuln.feeds.osv import OSVSource
        from helpers import aff, osv
        self.host("w", "debian", "12", [deb("zlib1g", "1:1.2.13.dfsg-1", "zlib"),
                                        deb("libssl3", "3.0.7-1+deb12u2", "openssl")])
        correlate(self.db)
        z = find(self.db, "w", "CVE-2099-0006")[0]
        o = find(self.db, "w", "CVE-2099-0001", "package")[0]
        # the distribution revises its data: zlib in Debian 12 was never affected
        rec = osv("DEBIAN-CVE-2099-0006", ["CVE-2099-0006"], [aff("Debian:12", "zlib", "1:1.2.13.dfsg-1")],
                  modified="2099-02-01T00:00:00Z")
        OSVSource(self.db, {"store_all_releases": True}, Fetcher(offline=True), self.tmp).import_record(rec)
        st = correlate(self.db)
        self.assertEqual(st.get("withdrawn"), 1)
        self.assertEqual(st.get("remediated", 0), 0)
        zf = self.db.one("SELECT * FROM findings WHERE id=?", (z["id"],))
        self.assertEqual((zf["state"], zf["applicability"]), ("closed", "not-applicable"))
        # a real upgrade is a remediation
        self.host("w", "debian", "12", [deb("zlib1g", "1:1.2.13.dfsg-1", "zlib"),
                                        deb("libssl3", "3.0.7-1+deb12u5", "openssl")])
        st = correlate(self.db)
        self.assertEqual(st.get("remediated"), 1)
        self.assertEqual(self.db.one("SELECT state FROM findings WHERE id=?", (o["id"],))["state"], "closed")


class TestKernelSubsystemGate(Base):
    """Distro data marks kernel CVEs affected per release, whatever the running kernel's feature set."""

    def _add(self, vid, summary):
        from fleetvuln.feeds.base import Fetcher
        from fleetvuln.feeds.osv import OSVSource
        from helpers import aff, osv
        src = OSVSource(self.db, {}, Fetcher(offline=True), self.tmp)
        with self.db.tx():
            src.import_record(osv("DEBIAN-" + vid, [vid], [aff("Debian:12", "linux")], summary=summary,
                                  severity="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"))

    def test_absent_subsystem_is_weak_evidence_and_capped(self):
        self._add("CVE-2099-7001", "In the Linux kernel, the following vulnerability has been resolved: "
                                   "bcachefs: fix a use-after-free in journal replay")
        self._add("CVE-2099-7002", "In the Linux kernel, the following vulnerability has been resolved: "
                                   "netfilter: nf_tables: fix a use-after-free")
        pk = [deb("linux-image-6.1.0-26-amd64", "6.1.112-1", "linux-signed-amd64", "6.1.112+1")]
        self.host("k9", "debian", "12", pk, kernel={"release": "6.1.0-26-amd64", "version": "#1 SMP Debian 6.1.112-1"})
        correlate(self.db)
        gated = find(self.db, "k9", "CVE-2099-7001")[0]
        expl = json.loads(gated["explanation"])
        self.assertEqual(gated["verdict"], "affected", "the verdict is kept: never a silent not-affected")
        self.assertEqual(expl["weak_evidence"], "subsystem-absent")
        self.assertTrue(any("bcachefs, introduced in Linux 6.7" in n for n in expl["notes"]))
        self.assertEqual(gated["effective_severity"], "low")
        control = find(self.db, "k9", "CVE-2099-7002")[0]
        self.assertNotIn("weak_evidence", json.loads(control["explanation"]))
        self.assertEqual(control["effective_severity"], "high")

    def test_newer_kernel_is_not_gated(self):
        self._add("CVE-2099-7003", "In the Linux kernel, the following vulnerability has been resolved: "
                                   "io_uring/net: fix a refcount leak")
        pk = [deb("linux-image-6.1.0-26-amd64", "6.1.112-1", "linux-signed-amd64", "6.1.112+1")]
        self.host("k8", "debian", "12", pk, kernel={"release": "6.1.0-26-amd64", "version": "#1 SMP Debian 6.1.112-1"})
        correlate(self.db)
        f = find(self.db, "k8", "CVE-2099-7003")[0]
        self.assertNotIn("weak_evidence", json.loads(f["explanation"]), "io_uring (5.1) exists in 6.1")
