#!/usr/bin/env python3
"""Supply-chain guard for fleetvuln (runs in CI on every push and pull request).

fleetvuln's collector runs, often via sudo, on every host of a fleet, and the server holds a map of the
fleet's weaknesses.  A malicious contribution does not need to look malicious: one extra network call,
one "harmless" probe argument or one quietly narrowed comparison is enough.  This script enforces, without
judgement, the invariants a reviewer could miss.  Changing an allow-list below is itself a security
decision: such a change needs the owner's explicit approval (see CODEOWNERS and CONTRIBUTING).

Checks:
  1. Python imports: standard library only (plus the project's own modules).
  2. Network / process / dynamic-loading modules only in the files that already need them.
  3. No dynamic code execution (eval/exec/compile/__import__, os.system/popen, pickle/marshal/ctypes).
  4. Outbound URL hosts in shipped code only from the feed allow-list.
  5. Collector script: no network tools, no interpreters, no writes, no eval; probe table restricted
     to plain binary names and an allow-list of version arguments.
  6. GitHub workflows: no pull_request_target/workflow_run, actions pinned to full commit SHAs,
     read-only default permissions.
  7. Every tracked file: no binaries, no invisible/bidirectional Unicode controls (Trojan Source),
     no long base64/hex blobs; source files only a small set of typographic non-ASCII characters.
"""
from __future__ import annotations

import ast
import os
import re
import subprocess
import sys

ROOT = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                      check=True).stdout.strip()
os.chdir(ROOT)
# Owner decision (2026-12-04): the API fuzzer must be free to carry any character set (invisible and
# bidirectional controls, homoglyphs, blobs, raw sockets) -- that is its purpose -- so it is excluded from
# this guard entirely.  Exactly this one path.
GUARD_EXEMPT = {"tests/fuzz_api.py"}
FILES = [f for f in subprocess.run(["git", "ls-files", "-z"], capture_output=True, text=True,
                                   check=True).stdout.split("\0") if f and os.path.isfile(f) and f not in GUARD_EXEMPT]
problems: list[str] = []


def bad(path: str, msg: str) -> None:
    problems.append(f"{path}: {msg}")


# ----------------------------------------------------------------------------- allow-lists (owner-approved)
LOCAL_MODULES = {"fleetvuln", "helpers"}
OPTIONAL_STDLIB = {"tomllib"}  # stdlib from 3.11; imported conditionally on older Pythons

# module (prefix) -> files allowed to import it
SENSITIVE_MODULES = {
    "subprocess": {"fleetvuln/collect.py", "fleetvuln/notify.py", "tools/check-supply-chain.py"},
    "urllib.request": {"fleetvuln/feeds/base.py", "fleetvuln/notify.py"},
    "urllib.error": {"fleetvuln/feeds/base.py"},
    "http": {"fleetvuln/api/server.py"},
    "ssl": {"fleetvuln/api/server.py"},
    "smtplib": {"fleetvuln/notify.py"},
    "importlib": {"fleetvuln/plugins.py"},
    "socket": set(), "socketserver": set(), "ftplib": set(), "telnetlib": set(), "xmlrpc": set(),
    "asyncio": set(), "ctypes": set(), "pickle": set(), "marshal": set(), "shelve": set(),
    "multiprocessing": set(), "webbrowser": set(), "pty": set(), "code": set(), "codeop": set(),
}
TEST_EXEMPT = ("tests/",)  # tests may use subprocess/http to drive the real binaries and server
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__"}
FORBIDDEN_ATTRS = {"system", "popen", "execv", "execve", "execvp", "execvpe", "execl", "execlp",
                   "spawnl", "spawnv", "spawnvp", "startfile"}

URL_HOSTS = {
    "osv-vulnerabilities.storage.googleapis.com",
    "services.nvd.nist.gov",
    "www.cisa.gov",
    "epss.empiricalsecurity.com",
    "salsa.debian.org",            # Debian security tracker data/CVE/list (owner, 2026-12-05)
    "security.access.redhat.com",  # Red Hat CSAF/VEX (owner, 2026-12-05)
    "security-metadata.canonical.com",  # Ubuntu VEX (owner, 2026-12-06)
    "raw.githubusercontent.com",   # exploit indexes: Metasploit, nuclei-templates, PoC-in-GitHub (owner, 2026-12-06)
    "gitlab.com",                  # Exploit Database index files_exploits.csv (owner, 2026-12-06)
    "fleetvuln.example",  # documentation placeholder
}

COLLECTOR = "fleetvuln/collectors/collect.sh"
PROBE_ARGS = {"--version", "-version", "-v", "-V", "version", "-bV", "-d mail_version"}
COLLECTOR_FORBIDDEN = re.compile(
    r"/dev/(tcp|udp)/|(?<![/\w.*-])(curl|wget|nc|ncat|netcat|socat|telnet|ssh|scp|sftp|ftp|tftp|rsync|eval|exec|source|"
    r"base64|xxd|uudecode|openssl|python[0-9.]*|perl|ruby|php|node|lua|tclsh|crontab|systemctl|service|"
    r"chmod|chown|useradd|usermod|passwd|rm|mv|cp|tee|dd|mkfifo|nohup|kill|pkill|sudo|su|mount|insmod|"
    r"modprobe|iptables|nft)\b(?![/*\w.-])")
# The one place the collector writes (owner decision, 2026-12-06): an rpm database inside a container is copied to a
# private directory from mktemp -d, read there with the host's rpm and removed, so nothing is written to the container.
# Only these exact lines are allowed, each once, and $RTMP is set nowhere else.
COLLECTOR_TMP_WRITES = {
    'elif RTMP=$(mktemp -d 2>/dev/null) && [ -d "$RTMP" ]; then',
    '[ -f "$x" ] && ! [ -L "$x" ] && cp "$x" "$RTMP/" 2>/dev/null',
    'rm -rf "${RTMP:?}"',
}
REDIRECT_TO_FILE = re.compile(r"(?<![0-9&<])>>?\s*(?!/dev/null\b|&)[^\s;|)]")

ALLOWED_NON_ASCII = set("\u00b7\u2014\u2013\u201c\u201d\u2018\u2019\u2026\u2192\u2190\u2194\u2265\u2264\u00d7")  # typographic only
INVISIBLE = re.compile("[\\u00ad\\u061c\\u180e\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2064\\u2066-\\u2069\\ufeff]")
BLOB = re.compile(r"[A-Za-z0-9+/]{160,}={0,2}|[0-9a-fA-F]{256,}")
SOURCE_EXT = (".py", ".sh", ".yml", ".yaml", ".toml", ".json", ".service", ".timer", ".cfg", ".ini")
BLOB_EXEMPT = {"LICENSE"}


# ----------------------------------------------------------------------------- 1-3: Python
def stdlib_names() -> set:
    names = set(getattr(sys, "stdlib_module_names", ()))
    if not names:  # Python < 3.10: the guard itself runs in CI on a current Python
        print("check-supply-chain: needs Python >= 3.10", file=sys.stderr)
        sys.exit(2)
    return names


STDLIB = stdlib_names()
for path in FILES:
    if not path.endswith(".py"):
        continue
    try:
        tree = ast.parse(open(path, encoding="utf-8").read(), path)
    except SyntaxError as e:
        bad(path, f"does not parse: {e}")
        continue
    is_test = path.startswith(TEST_EXEMPT)
    for node in ast.walk(tree):
        mods = []
        if isinstance(node, ast.Import):
            mods = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            mods = [node.module]
        for m in mods:
            top = m.split(".")[0]
            if top not in STDLIB and top not in LOCAL_MODULES | OPTIONAL_STDLIB and not (
                    is_test and top.startswith("test_")):
                bad(path, f"non-stdlib import '{m}' (fleetvuln is stdlib-only; new dependencies need owner approval)")
            if is_test:
                continue
            for sm, allowed in SENSITIVE_MODULES.items():
                if (m == sm or m.startswith(sm + ".")) and path not in allowed:
                    bad(path, f"imports '{m}': network/process/dynamic module not allowed in this file")
        if is_test:
            continue
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALLS:
            bad(path, f"line {node.lineno}: dynamic code execution '{node.func.id}()'")
        if isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_ATTRS and \
                isinstance(node.value, ast.Name) and node.value.id in ("os", "posix", "pty"):
            bad(path, f"line {node.lineno}: process execution 'os.{node.attr}'")
        if isinstance(node, ast.keyword) and node.arg == "shell" and \
                not (isinstance(node.value, ast.Constant) and node.value.value is False):
            bad(path, f"line {node.value.lineno}: subprocess with shell=")

# ----------------------------------------------------------------------------- 4: URLs in shipped code
URL = re.compile(r"\b(?:https?|ftp)://([A-Za-z0-9.-]+)")
for path in FILES:
    if path.startswith("fleetvuln/") and path.endswith((".py", ".sh", ".json")):
        for host in URL.findall(open(path, encoding="utf-8", errors="replace").read()):
            if host.lower() not in URL_HOSTS:
                bad(path, f"outbound URL host '{host}' is not in the feed allow-list")

# ----------------------------------------------------------------------------- 5: collector
if os.path.exists(COLLECTOR):
    lines = open(COLLECTOR, encoding="utf-8").read().split("\n")
    in_probes = False
    probes = 0
    tmp_writes = set()
    for n, line in enumerate(lines, 1):
        if line.startswith("PROBES='"):
            in_probes, line = True, line[len("PROBES='"):]
        if in_probes:
            end = line.endswith("'")
            entry = line[:-1] if end else line
            if entry:
                parts = entry.split("|")
                if len(parts) != 3 or not re.fullmatch(r"[a-z0-9_.+-]+", parts[0]) or \
                        not re.fullmatch(r"[A-Za-z0-9_.+-]+", parts[1]) or parts[2] not in PROBE_ARGS:
                    bad(COLLECTOR, f"line {n}: probe entry not in the allowed form key|binary|{sorted(PROBE_ARGS)}")
                probes += 1
            if end:
                in_probes = False
            continue
        if line.strip() in COLLECTOR_TMP_WRITES:
            if line.strip() in tmp_writes:
                bad(COLLECTOR, f"line {n}: the temporary-directory exception is used more than once: {line.strip()[:100]}")
            tmp_writes.add(line.strip())
            continue
        if re.search(r"\bRTMP=", line):
            bad(COLLECTOR, f"line {n}: RTMP is set only from mktemp -d: {line.strip()[:100]}")
        code = line.split("#", 1)[0] if not line.lstrip().startswith("#") else ""
        code = re.sub(r"'[^']*'", "''", code)  # literal patterns/format strings are data
        if COLLECTOR_FORBIDDEN.search(code):
            bad(COLLECTOR, f"line {n}: forbidden command/construct: {line.strip()[:100]}")
        if REDIRECT_TO_FILE.search(code):
            bad(COLLECTOR, f"line {n}: output redirected to a file (the collector must not write): "
                           f"{line.strip()[:100]}")
    if probes < 10:
        bad(COLLECTOR, "probe table not found or truncated")

# ----------------------------------------------------------------------------- 6: workflows
for path in FILES:
    if path.startswith(".github/workflows/") and path.endswith((".yml", ".yaml")):
        text = open(path, encoding="utf-8").read()
        if re.search(r"\b(pull_request_target|workflow_run)\b", text):
            bad(path, "pull_request_target/workflow_run triggers are forbidden")
        if not re.search(r"(?m)^permissions:", text):
            bad(path, "top-level 'permissions:' (read-only) is required")
        for ref in re.findall(r"uses:\s*([^\s#]+)", text):
            if ref.startswith("./"):
                continue
            if not re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", ref):
                bad(path, f"action '{ref}' must be pinned to a full commit SHA")

# ----------------------------------------------------------------------------- 7: all files
for path in FILES:
    raw = open(path, "rb").read()
    if b"\0" in raw:
        bad(path, "binary file (not allowed in the repository)")
        continue
    text = raw.decode("utf-8", errors="replace")
    if "\ufffd" in text:
        bad(path, "not valid UTF-8")
    for n, line in enumerate(text.split("\n"), 1):
        if INVISIBLE.search(line):
            bad(path, f"line {n}: invisible or bidirectional Unicode control character")
        if path not in BLOB_EXEMPT and BLOB.search(line):
            bad(path, f"line {n}: long encoded blob")
        if path.endswith(SOURCE_EXT):
            odd = {c for c in line if ord(c) > 127 and c not in ALLOWED_NON_ASCII}
            if odd:
                bad(path, f"line {n}: unexpected non-ASCII characters {sorted(odd)} (homoglyph risk)")

if problems:
    print("supply-chain check FAILED:", file=sys.stderr)
    for p in problems:
        print("  " + p, file=sys.stderr)
    sys.exit(1)
print(f"supply-chain: ok ({len(FILES)} files)")
