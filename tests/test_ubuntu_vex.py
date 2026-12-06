"""Ubuntu VEX (#39): the Ubuntu Security Team's per-release decisions grade OSV's 'affected, no fix' verdicts."""
import io
import json
import os
import tarfile
import unittest

from helpers import TempDir, aff, make_db, osv

from fleetvuln import inventory
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM
from fleetvuln.feeds.base import Fetcher
from fleetvuln.feeds.osv import OSVSource
from fleetvuln.feeds.ubuntu_vex import Scope, UbuntuVEXSource, classify, doc_rows, ecosystem

CODENAMES = {"jammy": "22.04", "noble": "24.04", "oracular": "24.10", "xenial": "16.04"}
CRIT = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
IGNORED = ("This package (for the given release) is vulnerable to the CVE, the problem is understood, but the Ubuntu "
           "Security Team decided to not fix it. CVE Notes / justification: ")
NEEDED = "This package (for the given release) is vulnerable to the CVE and needs fixing. CVE Notes / justification: "
PENDING = "This package (for the given release) is vulnerable to the CVE, needs fixing, and it is being actively worked on."
EOL = "This package (for the given release) is no longer supported. Please upgrade your system."
DEFERRED = ("This package (for the given release) is vulnerable to the CVE, the problem is understood, but it is "
            "currently deferred. CVE Notes / justification: ")
NOT_AFF = ("This package (for the given release), while related to the CVE in some way, is not affected by the issue. "
           "CVE Notes / justification: ")
DNE = "This package (for the given release) does not exist in the archive."
TRIAGE = "Ubuntu Security Team classified this CVE as of Medium priority."


def product(pkg, distro, arch="source", ver="1.0-1"):
    return {"@id": f"pkg:deb/ubuntu/{pkg}@{ver}?arch={arch}&distro={distro}"}


def stmt(cve, status, products, action="", impact="", notes="", justification=None):
    s = {"vulnerability": {"@id": f"https://nvd.nist.gov/vuln/detail/{cve}", "name": cve}, "timestamp": "2099-01-01",
         "products": products, "status": status}
    if action:
        s["action_statement"] = action
    if impact:
        s["impact_statement"] = impact
    if notes:
        s["status_notes"] = notes
    if justification:
        s["justification"] = justification
    return s


def vex_doc(cve, statements):
    return {"@context": "https://openvex.dev/ns/v0.2.0", "@id": f"https://ubuntu.example.com/{cve}",
            "author": "synthetic", "timestamp": "2099-01-01", "version": 1, "statements": statements}


def write_archive(path, docs):
    with tarfile.open(path, "w:xz") as tf:
        for d in docs:
            cve = d["statements"][0]["vulnerability"]["name"]
            data = json.dumps(d).encode()
            ti = tarfile.TarInfo(f"vex/cve/2099/{cve}.json")
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        ti = tarfile.TarInfo("vex/usn/USN-9999-1.json")  # notices are not read
        ti.size = 2
        tf.addfile(ti, io.BytesIO(b"{}"))


def host_text(name, pkgs, pro=False):
    lines = ["#fleetvuln-inventory 1", f"M\thostname\t{name}", f"M\tmachine_id\tmid-{name}", "M\tos.id\tubuntu",
             "M\tos.version_id\t24.04"]
    if pro:
        lines.append("M\tfact.ubuntu_pro\t1")
    for binary, source in pkgs:
        lines.append(f"P\tdeb\t{binary}\t1.0-1\t{source} (1.0-1)\tamd64")
    return "\n".join(lines) + "\n"


PKGS = [("libign1", "libign"), ("libna1", "libna"), ("libtri1", "libtri"), ("libdef1", "libdef"),
        ("libpend1", "libpend"), ("libneed1", "libneed"), ("libpro1", "libpro")]


def archive_docs():
    n = "noble"
    return [
        vex_doc("CVE-2099-9101", [stmt("CVE-2099-9101", "affected",
                                       [product("libign", n), product("libign1", n, "amd64")],
                                       action=IGNORED + "upstream unmaintained")]),
        vex_doc("CVE-2099-9102", [stmt("CVE-2099-9102", "not_affected", [product("libna", n)],
                                       impact=NOT_AFF + "vulnerable code introduced in a later version",
                                       justification="vulnerable_code_not_present")]),
        vex_doc("CVE-2099-9103", [stmt("CVE-2099-9103", "under_investigation", [product("libtri", n)], notes=TRIAGE)]),
        vex_doc("CVE-2099-9104", [stmt("CVE-2099-9104", "under_investigation", [product("libdef", n)],
                                       notes=DEFERRED + "fix needs a library transition")]),
        vex_doc("CVE-2099-9105", [stmt("CVE-2099-9105", "affected", [product("libpend", n)], action=PENDING)]),
        vex_doc("CVE-2099-9106", [stmt("CVE-2099-9106", "affected", [product("libneed", n)], action=NEEDED, notes=TRIAGE)]),
        vex_doc("CVE-2099-9107", [stmt("CVE-2099-9107", "affected", [product("libpro", n)], action=IGNORED),
                                  stmt("CVE-2099-9107", "affected", [product("libpro", "esm-apps/noble")], action=PENDING)]),
        vex_doc("CVE-2099-9108", [stmt("CVE-2099-9108", "affected", [product("libother", n)], action=IGNORED)]),
    ]


class ParseTest(unittest.TestCase):
    def test_ecosystem(self):
        self.assertEqual(ecosystem("noble", CODENAMES), "Ubuntu:24.04:LTS")
        self.assertEqual(ecosystem("oracular", CODENAMES), "Ubuntu:24.10")
        self.assertEqual(ecosystem("esm-apps/noble", CODENAMES), "Ubuntu:Pro:24.04:LTS")
        self.assertEqual(ecosystem("esm-infra-legacy/xenial", CODENAMES), "Ubuntu:Pro:16.04:LTS")
        self.assertEqual(ecosystem("xenial/esm", CODENAMES), "Ubuntu:Pro:16.04:LTS")
        for special in ("fips/jammy", "realtime/jammy", "fips-updates/noble", "unknowncodename", "esm-apps/oracular"):
            self.assertIsNone(ecosystem(special, CODENAMES), special)

    def test_classify(self):
        c = lambda **kw: classify(stmt("CVE-2099-9100", **kw))
        self.assertEqual(c(status="affected", products=[], action=IGNORED + "minor"), ("ignored", "minor"))
        self.assertEqual(c(status="affected", products=[], action=IGNORED), ("ignored", ""))
        self.assertEqual(c(status="affected", products=[], action=EOL), ("end-of-life", ""))
        self.assertEqual(c(status="affected", products=[], action=PENDING), ("pending", ""))
        self.assertIsNone(c(status="affected", products=[], action=NEEDED + "x"))
        self.assertEqual(c(status="under_investigation", products=[], notes=DEFERRED + "why"), ("postponed", "why"))
        self.assertEqual(c(status="under_investigation", products=[], notes=TRIAGE), ("undetermined", ""))
        self.assertEqual(c(status="not_affected", products=[], impact=NOT_AFF, justification="component_not_present"),
                         ("not-affected", "component not present"))
        self.assertIsNone(c(status="not_affected", products=[], impact=DNE))
        self.assertIsNone(c(status="fixed", products=[]))

    def test_rows_scope_and_sources(self):
        doc = vex_doc("CVE-2099-9101", [stmt("CVE-2099-9101", "affected",
                                             [product("libign", "noble"), product("libign1", "noble", "amd64"),
                                              product("libign", "jammy"), product("libign", "fips/jammy")],
                                             action=IGNORED + "r")])
        rows = list(doc_rows(doc, CODENAMES))
        self.assertEqual([(r[0], r[1]) for r in rows], [("Ubuntu:22.04:LTS", "libign"), ("Ubuntu:24.04:LTS", "libign")])
        scoped = list(doc_rows(doc, CODENAMES, Scope(["Ubuntu:24.04:LTS"], ["libign", "libign1"])))
        self.assertEqual([(r[0], r[1], r[3], r[4]) for r in scoped], [("Ubuntu:24.04:LTS", "libign", "ignored", "r")])
        # binaries only when the statement names no source package
        bin_only = vex_doc("CVE-2099-9109", [stmt("CVE-2099-9109", "affected",
                                                  [product("libbin1", "noble", "amd64")], action=PENDING)])
        self.assertEqual([r[1] for r in doc_rows(bin_only, CODENAMES)], ["libbin1"])


class CorrelationTest(unittest.TestCase):
    def build(self, tmp):
        db = make_db(tmp)
        inventory.ingest_text(db, host_text("syn-noble", PKGS), SYSTEM, host_id="syn-noble")
        inventory.ingest_text(db, host_text("syn-noble-pro", PKGS, pro=True), SYSTEM, host_id="syn-noble-pro")
        o = OSVSource(db, {}, Fetcher(offline=True), tmp)
        for i, (_, src) in enumerate(PKGS):
            cve = f"CVE-2099-910{i + 1}"
            o.import_record(osv(f"UBUNTU-{cve}", [cve], [aff("Ubuntu:24.04:LTS", src)], severity=CRIT))
        o.import_record(osv("UBUNTU-CVE-2099-9107-PRO", ["CVE-2099-9107"], [aff("Ubuntu:Pro:24.04:LTS", "libpro")],
                            severity=CRIT))
        o.mark_families_synced()
        path = os.path.join(tmp, "vex-all.tar.xz")
        write_archive(path, archive_docs())
        src = UbuntuVEXSource(db, {"url": "file://" + path}, Fetcher(), tmp)
        return db, src

    def findings(self, db, host):
        return {r["vuln_id"]: r for r in db.q("SELECT * FROM findings WHERE host_id=?", (host,))}

    def test_decisions_grade_verdicts(self):
        with TempDir() as tmp:
            db, src = self.build(tmp)
            res = src.sync(log=lambda m: None)
            self.assertEqual((res["documents"], res["errors"]), (8, 0))
            notes = {(r["ecosystem"], r["package"], r["vuln_id"]): r["status"] for r in db.q("SELECT * FROM distro_notes")}
            self.assertNotIn(("Ubuntu:24.04:LTS", "libother", "CVE-2099-9108"), notes)  # not installed: not kept
            self.assertNotIn(("Ubuntu:24.04:LTS", "libneed", "CVE-2099-9106"), notes)   # needs fixing: OSV says it
            runner.correlate(db, log=lambda m: None)
            f = self.findings(db, "syn-noble")
            ex = {k: json.loads(v["explanation"]) for k, v in f.items()}
            self.assertEqual(f["CVE-2099-9101"]["verdict"], "affected")
            self.assertEqual(ex["CVE-2099-9101"]["distro_note"]["status"], "ignored")
            self.assertIn("upstream unmaintained", " ".join(ex["CVE-2099-9101"]["notes"]))
            self.assertEqual(f["CVE-2099-9101"]["effective_severity"], "critical")  # Ubuntu 'ignored' is not capped
            self.assertNotIn(f.get("CVE-2099-9102", {"verdict": "not-affected"})["verdict"],
                             ("affected", "possibly-affected"))  # Ubuntu: not affected
            self.assertEqual(f["CVE-2099-9103"]["verdict"], "possibly-affected")
            self.assertEqual(f["CVE-2099-9104"]["verdict"], "affected")
            self.assertEqual(f["CVE-2099-9104"]["effective_severity"], "medium")    # deferred: distro_no_dsa_cap
            self.assertIn("preparing a fix", " ".join(ex["CVE-2099-9105"]["notes"]))
            self.assertEqual(f["CVE-2099-9106"]["verdict"], "affected")
            self.assertIsNone(ex["CVE-2099-9106"].get("distro_note"))
            # one release, two statements: the Pro one where Pro is enabled
            self.assertEqual(ex["CVE-2099-9107"]["distro_note"]["status"], "ignored")
            pro = json.loads(self.findings(db, "syn-noble-pro")["CVE-2099-9107"]["explanation"])
            self.assertEqual(pro["distro_note"]["status"], "pending")

    def test_scope_follows_the_fleet(self):
        with TempDir() as tmp:
            db, src = self.build(tmp)
            first = src.sync(log=lambda m: None)
            inventory.ingest_text(db, host_text("syn-noble-2", PKGS + [("libother1", "libother")]), SYSTEM,
                                  host_id="syn-noble-2")
            second = src.sync(log=lambda m: None)
            self.assertNotEqual(first["scope"], second["scope"])
            self.assertIsNotNone(db.one("SELECT 1 FROM distro_notes WHERE package='libother'"))

    def test_no_ubuntu_hosts(self):
        with TempDir() as tmp:
            db = make_db(tmp)
            res = UbuntuVEXSource(db, {}, Fetcher(offline=True), tmp).sync(log=lambda m: None)
            self.assertEqual(res, {"skipped": "no Ubuntu hosts"})


if __name__ == "__main__":
    unittest.main()
