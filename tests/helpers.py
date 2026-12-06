"""Synthetic, offline advisory data in the real OSV / NVD / KEV formats.

All identifiers are fictitious (CVE-2099-*), so fixtures can never be
mistaken for real advisories.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from fleetvuln.db import Actor, Database  # noqa: E402

AI = Actor("test-agent", "ai", {"read", "inventory", "agent"}, "t-ai")
HUMAN = Actor("test-human", "human", {"read", "inventory", "agent", "admin"}, "t-human")


def osv(id_, cves, affected, published="2099-01-10T00:00:00Z", modified="2099-01-11T00:00:00Z", severity=None,
        summary="test advisory"):
    rec = {"schema_version": "1.6.0", "id": id_, "upstream": cves, "published": published, "modified": modified,
           "summary": summary, "affected": affected}
    if severity:
        rec["severity"] = [{"type": "CVSS_V3", "score": severity}]
    return rec


def aff(eco, name, fixed=None, introduced="0", versions=None):
    ev = [{"introduced": introduced}]
    if fixed:
        ev.append({"fixed": fixed})
    a = {"package": {"ecosystem": eco, "name": name}, "ranges": [{"type": "ECOSYSTEM", "events": ev}]}
    if versions:
        a["versions"] = versions
    return a


def nvd_cve(cid, desc, score=None, cpes=None, cna=None, published="2099-01-05T00:00:00.000"):
    cve = {"id": cid, "published": published, "lastModified": "2099-01-12T00:00:00.000", "vulnStatus": "Analyzed",
           "descriptions": [{"lang": "en", "value": desc}], "references": [], "metrics": {}, "configurations": []}
    if score is not None:
        cve["metrics"]["cvssMetricV31"] = [{"type": "Primary", "cvssData": {"baseScore": score,
                                                                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]
    if cpes:
        cve["configurations"] = [{"nodes": [{"operator": "OR", "cpeMatch": [dict(vulnerable=True, **m) for m in cpes]}]}]
    if cna:
        cve["affected"] = [{"source": "cna@example", "affectedData": cna}]
    return {"vulnerabilities": [{"cve": cve}]}


OSV_RECORDS = [
    # openssl: Debian 12 backported the fix into 3.0.7-1+deb12u5; upstream fixed it in 3.0.8
    osv("DEBIAN-CVE-2099-0001", ["CVE-2099-0001"], [aff("Debian:12", "openssl", "3.0.7-1+deb12u5")]),
    # openssh: Debian 12 fixed in deb12u3; Debian 11 not listed (not affected there)
    osv("DEBIAN-CVE-2099-0002", ["CVE-2099-0002"], [aff("Debian:12", "openssh", "1:9.2p1-2+deb12u3"),
                                                     aff("Debian:13", "openssh", "1:9.7p1-7")]),
    # kernel: Debian 12 linux fixed in 6.1.119-1
    osv("DEBIAN-CVE-2099-0004", ["CVE-2099-0004"], [aff("Debian:12", "linux", "6.1.119-1")]),
    # unfixed in the distro
    osv("DEBIAN-CVE-2099-0006", ["CVE-2099-0006"], [aff("Debian:12", "zlib")]),
    # Alpine and Rocky to exercise apk / rpm comparison
    osv("ALPINE-CVE-2099-0001", ["CVE-2099-0001"], [aff("Alpine:v3.20", "openssl", "3.3.2-r1")]),
    osv("RLSA-2099:0001", ["CVE-2099-0001"], [aff("Rocky Linux:9", "openssl", "1:3.0.7-28.el9_4")]),
]

NVD_PAGES = [
    nvd_cve("CVE-2099-0001", "Test flaw in OpenSSL X.400 address processing.", 7.4,
            cpes=[{"criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "versionStartIncluding": "3.0.0",
                   "versionEndExcluding": "3.0.8"},
                  {"criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "versionStartIncluding": "1.0.1",
                   "versionEndExcluding": "1.0.2zg"}], published="2099-01-05T00:00:00.000"),
    nvd_cve("CVE-2099-0002", "Test race condition in OpenSSH sshd signal handler.", 8.1,
            cpes=[{"criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "versionStartIncluding": "8.5",
                   "versionEndExcluding": "9.8"}]),
    # analysed by the CNA only (NVD backlog): product + versions, no CPE
    nvd_cve("CVE-2099-0003", "Test heap overflow in nginx resolver.", 9.8,
            cna=[{"vendor": "F5", "product": "nginx", "defaultStatus": "unaffected",
                  "versions": [{"version": "1.0.0", "lessThan": "1.27.3", "status": "affected", "versionType": "semver"}]}]),
    nvd_cve("CVE-2099-0004", "Test use-after-free in the Linux kernel netfilter.", 7.8,
            cpes=[{"criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", "versionStartIncluding": "5.10",
                   "versionEndExcluding": "6.1.119"}]),
    # an old CVE (published before CentOS 6 EOL) and a new one (after EOL), both in openssl 1.0.1
    nvd_cve("CVE-2014-99999", "Test old OpenSSL flaw.", 7.5,
            cpes=[{"criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "versionStartIncluding": "1.0.1",
                   "versionEndExcluding": "1.0.1g"}], published="2014-04-07T00:00:00.000"),
    nvd_cve("CVE-2099-0005", "Test new OpenSSL flaw found after CentOS 6 EOL.", 9.1,
            cpes=[{"criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "versionStartIncluding": "1.0.0",
                   "versionEndExcluding": "1.0.2zz"}], published="2099-02-01T00:00:00.000"),
    # an OpenSSL 3.3 branch flaw: only reachable through a vendored (statically linked) OpenSSL 3.3.x
    nvd_cve("CVE-2099-0008", "Test OpenSSL 3.3 branch flaw.", 7.5,
            cpes=[{"criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", "versionStartIncluding": "3.3.0",
                   "versionEndExcluding": "3.3.3"}]),
    # not yet analysed at all: only a description mentions the product
    nvd_cve("CVE-2099-0007", "Test unanalysed flaw in haproxy HTTP/2 handling.", None),
    nvd_cve("CVE-2099-0006", "Test zlib flaw.", 5.3,
            cpes=[{"criteria": "cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*", "versionEndExcluding": "1.3.2"}]),
]

KEV = {"dateReleased": "2099-01-20", "vulnerabilities": [
    {"cveID": "CVE-2099-0002", "dateAdded": "2099-01-15", "knownRansomwareCampaignUse": "Unknown"}]}


def make_db(tmp: str) -> Database:
    return Database(os.path.join(tmp, "fleetvuln.db"))


def load_fixtures(db: Database, tmp: str) -> None:
    from fleetvuln.feeds.base import Fetcher
    from fleetvuln.feeds.extra import KEVSource
    from fleetvuln.feeds.nvd import NVDSource
    from fleetvuln.feeds.osv import OSVSource
    f = Fetcher(offline=True)
    o = OSVSource(db, {"store_all_releases": True}, f, tmp)
    for r in OSV_RECORDS:
        o.import_record(r)
    o.mark_families_synced()
    o.save_state("osv:Red Hat", last_success="2099-01-01T00:00:00Z", status="ok")  # synced, but has no RHEL 6 data
    n = NVDSource(db, {}, f, tmp)
    for p in NVD_PAGES:
        n.import_page(p)
    KEVSource(db, {}, f, tmp).import_data(KEV)
    for name in ("nvd", "kev"):
        n.save_state(name, last_success="2099-01-20T00:00:00Z", status="ok")
    # make the unanalysed CVE count as recent for the keyword window
    from datetime import datetime, timezone
    with db.tx() as c:
        c.execute("UPDATE vulns SET published=? WHERE id='CVE-2099-0007'", (datetime.now(timezone.utc).strftime("%Y-%m-%d"),))


def deb(name, version, source=None, source_version=None, arch="amd64"):
    return {"class": "package", "pkg_type": "deb", "name": name, "version": version, "source_name": source or name,
            "source_version": source_version or version, "arch": arch}


def rpm(name, version, source=None):
    return {"class": "package", "pkg_type": "rpm", "name": name, "version": version, "source_name": source or name,
            "source_version": version}


def build_osv_mirror(root: str) -> str:
    """A file:// OSV mirror: <root>/<Ecosystem>/{modified_id.csv,all.zip,<ID>.json}"""
    by_eco: dict = {}
    for r in OSV_RECORDS:
        eco = r["affected"][0]["package"]["ecosystem"].split(":")[0]
        by_eco.setdefault(eco, []).append(r)
    for eco, recs in by_eco.items():
        d = os.path.join(root, eco)
        os.makedirs(d, exist_ok=True)
        with zipfile.ZipFile(os.path.join(d, "all.zip"), "w") as z:
            for r in recs:
                z.writestr(r["id"] + ".json", json.dumps(r))
        for r in recs:
            with open(os.path.join(d, r["id"] + ".json"), "w") as f:
                json.dump(r, f)
        with open(os.path.join(d, "modified_id.csv"), "w") as f:
            for r in sorted(recs, key=lambda x: x["modified"], reverse=True):
                f.write(f"{r['modified']},{r['id']}\n")
    return "file://" + root


class TempDir:
    def __enter__(self):
        self.path = tempfile.mkdtemp(prefix="fv-test-")
        return self.path

    def __exit__(self, *a):
        shutil.rmtree(self.path, ignore_errors=True)


# The label-only internet rules (policies written before the 'reachable' condition): tests of escalation and
# capping mechanics use them so that their fictitious packages need not look like network services.
LABEL_INTERNET_RULES = {"defaults": {
    "priority_rules": [
        {"if": {"kev": True, "verdict": ["affected", "possibly-affected"]}, "priority": "P1"},
        {"if": {"min_severity": "critical", "labels": {"exposure": "internet"}}, "priority": "P1"},
        {"if": {"min_severity": "critical"}, "priority": "P2"},
        {"if": {"min_severity": "high", "labels": {"exposure": "internet"}}, "priority": "P2"},
        {"if": {"watched": True}, "priority": "P2"},
        {"if": {"min_severity": "high"}, "priority": "P3"},
        {"if": {}, "priority": "P4"}],
    "escalate": [
        {"name": "known-exploited", "if": {"kev": True, "verdict": "affected"}},
        {"name": "critical-internet", "if": {"min_severity": "critical", "verdict": "affected",
                                             "labels": {"exposure": "internet"}}}]}}
