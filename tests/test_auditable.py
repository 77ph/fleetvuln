"""Rust programs built with cargo auditable: the collector finds the .dep-v0 section through the ELF headers alone
(od and awk, in dash, bash and busybox sh), the server decompresses the crate list, and a crate is reached when the
program it is compiled into listens on a public address."""
import json
import os
import shutil
import struct
import subprocess
import unittest
import zlib

from helpers import HUMAN, TempDir, aff, make_db, osv

from fleetvuln import config, inventory, lockfiles
from fleetvuln.correlate import runner
from fleetvuln.db import SYSTEM, loads
from fleetvuln.feeds.base import Fetcher
from fleetvuln.feeds.osv import OSVSource

NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
COLLECTOR = os.path.join(os.path.dirname(__file__), "..", "fleetvuln", "collectors", "collect.sh")
DEPS = {"packages": [
    {"name": "syn-server", "version": "0.1.0", "source": "local", "root": True, "dependencies": [1, 2, 3]},
    {"name": "syn-http", "version": "1.2.3", "source": "crates.io"},
    {"name": "syn-codegen", "version": "0.4.0", "source": "crates.io", "kind": "build"},
    {"name": "syn-fork", "version": "0.9.0", "source": "git"}]}


def section(deps=DEPS) -> bytes:
    return zlib.compress(json.dumps(deps).encode())


def elf(sections: dict, bits=64, endian="<") -> bytes:
    """A minimal ELF file: header, the sections' bytes, the section name table, the section header table."""
    names = b"\0" + b"".join(n.encode() + b"\0" for n in list(sections) + [".shstrtab"])
    hsize, ent = (64, 64) if bits == 64 else (52, 40)
    body, offs = b"", []
    for data in list(sections.values()) + [names]:
        offs.append(hsize + len(body))
        body += data
    shoff = hsize + len(body)
    shdrs = [b"\0" * ent]
    pos = 1
    for i, (n, data) in enumerate(list(sections.items()) + [(".shstrtab", names)]):
        if bits == 64:
            shdrs.append(struct.pack(endian + "IIQQQQIIQQ", pos, 1, 0, 0, offs[i], len(data), 0, 0, 1, 0))
        else:
            shdrs.append(struct.pack(endian + "IIIIIIIIII", pos, 1, 0, 0, offs[i], len(data), 0, 0, 1, 0))
        pos += len(n) + 1
    ident = b"\x7fELF" + bytes([2 if bits == 64 else 1, 1 if endian == "<" else 2, 1]) + b"\0" * 9
    if bits == 64:
        head = ident + struct.pack(endian + "HHIQQQIHHHHHH", 2, 62, 1, 0, 0, shoff, 0, hsize, 56, 0, ent,
                                   len(shdrs), len(shdrs) - 1)
    else:
        head = ident + struct.pack(endian + "HHIIIIIHHHHHH", 2, 3, 1, 0, 0, shoff, 0, hsize, 32, 0, ent,
                                   len(shdrs), len(shdrs) - 1)
    return head + body + b"".join(shdrs)


def collector_functions() -> str:
    """aud_hdr and aud_hex as the collector defines them."""
    with open(COLLECTOR) as f:
        src = f.read()
    return src[src.index("aud_hdr() {"):src.index('AUDPROCS=""')]


def shells() -> list:
    out = [s for s in ("dash", "bash") if shutil.which(s)]
    if shutil.which("busybox"):
        out.append("busybox sh")
    return out or ["sh"]


class CollectorTest(unittest.TestCase):
    def run_hex(self, sh: str, path: str, tmp: str) -> str:
        script = os.path.join(tmp, "aud.sh")
        with open(script, "w") as f:
            f.write("TAB=$(printf '\\t')\nwarn() { printf 'W\\t%s\\n' \"$*\"; }\n" + collector_functions()
                    + 'aud_hex "$1" /opt/syn/bin/syn-server\n')
        r = subprocess.run(sh.split() + [script, path], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.stderr, "", f"{sh}: {r.stderr[:300]}")
        return r.stdout

    def test_every_layout_in_every_shell(self):
        with TempDir() as tmp:
            for bits in (64, 32):
                for endian in ("<", ">"):
                    p = os.path.join(tmp, f"syn-{bits}{endian == '<' and 'le' or 'be'}")
                    with open(p, "wb") as f:
                        f.write(elf({".text": b"\x90" * 300, ".dep-v0": section(), ".comment": b"syn\0"},
                                    bits, endian))
                    for sh in shells():
                        out = self.run_hex(sh, p, tmp)
                        with self.subTest(sh=sh, bits=bits, endian=endian):
                            rest, blocks = lockfiles.split(out.splitlines())
                            self.assertEqual(len(blocks), 1, out[:300])
                            self.assertEqual(blocks[0]["kind"], "cargo-auditable")
                            self.assertEqual(blocks[0]["installed"], {"*"})
                            found, warns = lockfiles.components(blocks[0])
                            self.assertEqual(warns, [])
                            self.assertEqual({(c["name"], c["extra"]["build"]) for c in found},
                                             {("syn-http", False), ("syn-codegen", True)})

    def test_nothing_without_the_section(self):
        with TempDir() as tmp:
            plain, text, cut = (os.path.join(tmp, n) for n in ("plain", "text", "cut"))
            with open(plain, "wb") as f:
                f.write(elf({".text": b"\x90" * 64}))
            with open(text, "w") as f:
                f.write("#!/bin/sh\necho syn\n")
            with open(cut, "wb") as f:
                f.write(elf({".dep-v0": section()})[:80])   # the header points past the end of the file
            for sh in shells():
                for p in (plain, text, cut):
                    with self.subTest(sh=sh, p=os.path.basename(p)):
                        self.assertEqual(self.run_hex(sh, p, tmp), "")

    def test_hostile_headers(self):
        good = elf({".dep-v0": section(), ".text": b"\x90"})
        bad = {"shoff": good[:40] + struct.pack("<Q", 1 << 63) + good[48:],
               "shnum": good[:60] + struct.pack("<H", 65535) + good[62:],
               "strndx": good[:62] + struct.pack("<H", 9) + good[64:]}
        shoff = struct.unpack("<Q", good[40:48])[0]
        # the .dep-v0 section header (index 1): an offset and a size past any file
        bad["size"] = good[:shoff + 64 + 32] + struct.pack("<Q", (1 << 64) - 1) + good[shoff + 64 + 40:]
        bad["offset"] = good[:shoff + 64 + 24] + struct.pack("<Q", 1 << 62) + good[shoff + 64 + 32:]
        with TempDir() as tmp:
            for name, data in bad.items():
                p = os.path.join(tmp, name)
                with open(p, "wb") as f:
                    f.write(data)
                for sh in shells():
                    with self.subTest(sh=sh, case=name):
                        out = self.run_hex(sh, p, tmp)
                        if name in ("size", "offset"):   # the section is there and cannot be read: said, not hidden
                            self.assertEqual(out, "W\t/opt/syn/bin/syn-server: its cargo auditable section is empty "
                                                  "or larger than 512 KB\n")
                        else:
                            self.assertEqual(out, "")

    def test_a_similar_name_is_not_the_section(self):
        with TempDir() as tmp:
            p = os.path.join(tmp, "x")
            with open(p, "wb") as f:
                f.write(elf({".note.dep-v0": section(), ".text": b"\x90"}))
            self.assertEqual(self.run_hex(shells()[0], p, tmp), "")


def text(listeners=(), hexdata=None):
    hexdata = section().hex() if hexdata is None else hexdata
    lines = ["#fleetvuln-inventory 1", "M\thostname\tsyn-rs", "M\tmachine_id\tmid-syn-rs", "M\tos.id\tdebian",
             "M\tos.version_id\t12", "M\taddresses\t203.0.113.82", "M\texposure\t1"] + list(listeners)
    lines += ["F\tbegin\tcargo-auditable\t/opt/syn/bin/syn-server\t%d\tsite" % (len(hexdata) // 2)]
    lines += ["X\t" + hexdata[i:i + 128] for i in range(0, len(hexdata), 128)]
    lines += ["F\tinstalled\t*", "F\tend"]
    return "\n".join(lines) + "\n"


class ServerTest(unittest.TestCase):
    def test_parse(self):
        m = inventory.parse_collector_output(text())
        c = {x["name"]: x for x in m["components"] if x["class"] == "ecosystem"}
        self.assertEqual(sorted(c), ["syn-codegen", "syn-http"])     # local and git crates have no crates.io data
        self.assertEqual(c["syn-http"]["path"], "/opt/syn/bin/syn-server")
        self.assertEqual(c["syn-http"]["detection"], "cargo auditable")

    def test_unreadable_is_a_warning(self):
        m = inventory.parse_collector_output(text(hexdata="78" + "00" * 40))
        self.assertFalse([x for x in m["components"] if x["class"] == "ecosystem"])
        self.assertTrue(any("cargo auditable data not readable" in w for w in m["warnings"]))

    def test_a_bomb_is_refused(self):
        bomb = zlib.compress(b'{"packages": [' + b" " * (lockfiles.MAX_AUDITABLE + 10) + b"]}")
        found, warns = lockfiles.components({"kind": "cargo-auditable", "path": "/x", "installed": {"*"},
                                             "text": [bomb.hex()]})
        self.assertEqual(found, [])
        self.assertIn("larger than 8 MB", warns[0])

    def run_case(self, listeners=()):
        with TempDir() as tmp:
            db = make_db(tmp)
            config.apply(db, {"hosts": [{"id": "syn-rs"}]}, HUMAN)
            inventory.ingest_text(db, text(listeners), SYSTEM, host_id="syn-rs")
            o = OSVSource(db, {}, Fetcher(offline=True), tmp)
            o.import_record(osv("RUSTSEC-2099-0011", ["CVE-2099-7711"], [aff("crates.io", "syn-http", fixed="1.2.4")],
                                severity=NET))
            o.import_record(osv("RUSTSEC-2099-0012", ["CVE-2099-7712"],
                                [aff("crates.io", "syn-codegen", fixed="0.4.1")], severity=NET))
            o.mark_families_synced()
            runner.correlate(db, log=lambda m: None)
            return {r["vuln_id"]: (r["verdict"], loads(r["explanation"])["reachability"])
                    for r in db.q("SELECT * FROM findings")}

    def test_listening_program(self):
        f = self.run_case(["S\ttcp\t0.0.0.0\t8443\t/opt/syn/bin/syn-server\tsyn-server\t-"])
        self.assertEqual(f["CVE-2099-7711"][0], "affected")
        self.assertEqual(f["CVE-2099-7711"][1]["state"], "reachable")
        self.assertIn("compiled into /opt/syn/bin/syn-server, which listens", f["CVE-2099-7711"][1]["why"])
        self.assertEqual(f["CVE-2099-7712"][1]["state"], "unreachable")     # a build dependency is not in it
        self.assertIn("build dependency", f["CVE-2099-7712"][1]["why"])

    def test_quiet_program(self):
        f = self.run_case(["S\ttcp\t127.0.0.1\t8443\t/opt/syn/bin/syn-server\tsyn-server\t-",
                           "S\ttcp\t0.0.0.0\t443\t/usr/sbin/nginx\tnginx\tnginx-core"])
        self.assertEqual(f["CVE-2099-7711"][1]["state"], "conditional")


if __name__ == "__main__":
    unittest.main()
