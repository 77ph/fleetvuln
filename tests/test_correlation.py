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
