"""Golden verdict corpus: a frozen, complete set of findings for a synthetic heterogeneous fleet.

Any change that adds, removes or changes a finding (verdict, strategy, fix version, priority) fails
this test.  This is the guard against "harmless" changes that silently blind the correlator for a
class of vulnerabilities.  If a change is *intended*, regenerate the corpus and explain every line
of the diff in the pull request:

    FLEETVULN_UPDATE_GOLDEN=1 python -m unittest test_golden
"""
import json
import os
import unittest

from helpers import AI, TempDir, deb, load_fixtures, make_db, rpm

from fleetvuln import inventory
from fleetvuln.correlate.runner import correlate

GOLDEN = os.path.join(os.path.dirname(__file__), "golden_verdicts.json")

FLEET = [
    ("deb12-patched", "debian", "12", [deb("libssl3", "3.0.7-1+deb12u9", "openssl"),
                                       deb("openssh-server", "1:9.2p1-2+deb12u3", "openssh")], None),
    ("deb12-unpatched", "debian", "12", [deb("libssl3", "3.0.7-1+deb12u2", "openssl"),
                                         deb("openssh-server", "1:9.2p1-2+deb12u2", "openssh"),
                                         deb("zlib1g", "1:1.2.13.dfsg-1", "zlib")], None),
    ("deb11", "debian", "11", [deb("openssh-server", "1:8.4p1-5+deb11u3", "openssh")], None),
    ("deb12-kernel", "debian", "12", [deb("linux-image-6.1.0-26-amd64", "6.1.112-1", "linux"),
                                      deb("linux-image-6.1.0-28-amd64", "6.1.119-1", "linux")],
     {"release": "6.1.0-26-amd64", "version": "#1 SMP Debian 6.1.112-1"}),
    ("custom-kernel", "debian", "12", [], {"release": "6.0.9-custom", "version": "#3 SMP"}),
    ("alpine", "alpine", "3.20.3", [{"class": "package", "pkg_type": "apk", "name": "libssl3",
                                     "version": "3.3.2-r0", "source_name": "openssl"}], None),
    ("rocky-old", "rocky", "9.4", [rpm("openssl", "1:3.0.7-27.el9")], None),
    ("rocky-new", "rocky", "9.4", [rpm("openssl", "1:3.0.7-28.el9_4")], None),
    ("centos6-eol", "centos", "6.10", [rpm("openssl", "1.0.1e-58.el6_10")], None),
    ("srcbuilds", "debian", "12", [
        {"class": "source-build", "name": "openssl", "version": "3.0.7", "path": "/usr/local/ssl"},
        {"class": "source-build", "name": "nginx", "version": "1.24.0", "path": "/opt/nginx/sbin/nginx"},
        {"class": "source-build", "name": "haproxy", "version": "2.8.1", "path": "/usr/local/sbin/haproxy"},
        {"class": "source-build", "name": "openssh", "version": "9.9p1", "path": "/opt/ssh/sbin/sshd"}], None),
]


def snapshot() -> list:
    with TempDir() as tmp:
        db = make_db(tmp)
        load_fixtures(db, tmp)
        for hid, os_id, ver, comps, kernel in FLEET:
            inventory.ingest(db, {"host": {"hostname": hid, "machine_id": "mid-" + hid},
                                  "os": {"id": os_id, "version_id": ver}, "components": comps,
                                  "kernel": kernel or {}}, AI)
        correlate(db)
        rows = db.q("SELECT host_id, component_key, vuln_id, verdict, strategy, fix_version, priority "
                    "FROM findings ORDER BY host_id, component_key, vuln_id")
        out = [dict(r) for r in rows]
        db.conn.close()
        return out


class TestGoldenVerdicts(unittest.TestCase):
    def test_corpus_unchanged(self):
        got = snapshot()
        if os.environ.get("FLEETVULN_UPDATE_GOLDEN"):
            with open(GOLDEN, "w", encoding="utf-8") as fh:
                json.dump(got, fh, indent=1, sort_keys=True)
                fh.write("\n")
        with open(GOLDEN, encoding="utf-8") as fh:
            want = json.load(fh)
        key = lambda d: (d["host_id"], d["component_key"], d["vuln_id"])  # noqa: E731
        w, g = {key(d): d for d in want}, {key(d): d for d in got}
        problems = [f"MISSING (possible false negative): {k}" for k in sorted(w.keys() - g.keys())]
        problems += [f"NEW: {k} -> {g[k]['verdict']}" for k in sorted(g.keys() - w.keys())]
        problems += [f"CHANGED {k}: {w[k]} -> {g[k]}" for k in sorted(w.keys() & g.keys()) if w[k] != g[k]]
        self.assertFalse(problems, "golden verdict corpus changed:\n" + "\n".join(problems))
        self.assertGreater(len(want), 10)


if __name__ == "__main__":
    unittest.main()
