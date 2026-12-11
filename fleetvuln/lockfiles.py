"""Dependency lock files the collector found under site roots (composer.lock, package-lock.json,
npm-shrinkwrap.json, yarn.lock, Cargo.lock): parsed here, not on the host. A locked package that is not installed beside the
lock file (vendor/, node_modules/) is not on disk, so it is not a component; the count is reported instead.

A Rust program built with cargo auditable carries its own dependency list (ELF section .dep-v0: zlib-compressed JSON);
the collector sends the section as hex in a block of kind cargo-auditable, and every crate in it is compiled into
that program."""
from __future__ import annotations

import json
import re
import zlib
from typing import Optional

KINDS = {"composer.lock": "Packagist", "package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "yarn.lock": "npm",
         "Cargo.lock": "crates.io", "cargo-auditable": "crates.io"}
SCOPES = ("site", "dev")
MAX_PER_FILE = 20000
MAX_AUDITABLE = 8 << 20  # decompressed size of one program's dependency list
_NAME = re.compile(r"^(@[A-Za-z0-9._~-]+/)?[A-Za-z0-9._~-]+(/[A-Za-z0-9._~-]+)?$")
_VER = re.compile(r"^[0-9A-Za-z.+_~-]{1,100}$")


def split(lines: list) -> tuple:
    """Lines outside 'F begin ... F end', and the blocks: {kind, path, installed (set or None), text}."""
    rest, blocks, cur = [], [], None
    for line in lines:
        if line.startswith("F\t"):
            f = line.split("\t")
            if f[1:2] == ["begin"] and cur is None and len(f) > 3:
                cur = {"kind": f[2], "path": f[3], "installed": None, "text": [],
                       "scope": f[5] if len(f) > 5 and f[5] in SCOPES else "site"}
            elif f[1:2] == ["installed"] and cur is not None:
                cur["installed"] = set((f[2] if len(f) > 2 else "").split())
            elif f[1:2] == ["end"] and cur is not None:
                blocks.append(cur)
                cur = None
            continue
        if cur is not None:
            if line.startswith("X\t"):
                cur["text"].append(line[2:])
            continue
        rest.append(line)
    return rest, blocks  # a block cut short (no 'F end') is dropped: half a lock file is not evidence


def components(block: dict) -> tuple:
    """(components, warnings) for one lock file."""
    kind, path = block["kind"], block["path"]
    eco = KINDS.get(kind)
    if eco is None or not path.startswith("/"):
        return [], [f"unknown lock file {kind!r} at {path[:200]}"]
    root = path.rsplit("/", 1)[0]
    text = "\n".join(block["text"])
    try:
        if kind == "composer.lock":
            found = _composer(json.loads(text))
        elif kind == "yarn.lock":
            found = _yarn(text)
        elif kind == "Cargo.lock":
            found = _cargo(text)
        elif kind == "cargo-auditable":
            return _auditable(path, text)
        else:
            found = _npm(json.loads(text))
    except (ValueError, RecursionError, TypeError, AttributeError) as e:
        return [], [f"lock file not readable: {path[:200]} ({str(e)[:80]})"]
    inst = block["installed"]
    out, missing, seen = [], 0, set()
    for name, ver, dev, sub in found:
        if not _NAME.match(name) or not _VER.match(ver):
            continue
        top = name if kind == "composer.lock" else (sub or name)
        top = "/".join(top.split("/")[:2]) if top.startswith("@") or kind == "composer.lock" else top.split("/")[0]
        if inst is None or (top not in inst and "*" not in inst):
            missing += 1
            continue
        where = (f"{root}/vendor/{name}" if kind == "composer.lock" else f"{root}/target" if kind == "Cargo.lock"
                 else f"{root}/node_modules/{sub or name}")
        if (name, ver, where) in seen:
            continue
        seen.add((name, ver, where))
        out.append({"class": "ecosystem", "ecosystem": eco, "name": name, "version": ver, "path": where,
                    "detection": f"{kind}", "extra": {"lockfile": path, "root": root, "dev": bool(dev),
                                                      "scope": block.get("scope", "site")}})
        if len(out) >= MAX_PER_FILE:
            break
    warns = []
    if missing:
        warns.append(f"{path}: {missing} locked packages are not installed beside it (not counted)"
                     if inst is not None else
                     f"{path}: nothing installed beside it ({_BESIDE.get(kind, 'node_modules')}/ missing): {missing} "
                     "locked packages not counted")
    return out, warns


_BESIDE = {"composer.lock": "vendor", "Cargo.lock": "target"}


def _auditable(path: str, text: str) -> tuple:
    """The crates cargo auditable recorded in the program at path: registry crates only (a local or git crate has no
    crates.io data). A build dependency (build script, procedural macro) ran when the program was built and is not
    in it; it is kept, marked, so its findings say so."""
    try:
        z = zlib.decompressobj()
        raw = z.decompress(bytes.fromhex("".join(text.split())), MAX_AUDITABLE)
        if z.unconsumed_tail:
            raise ValueError("dependency list larger than 8 MB")
        pk = json.loads(raw.decode("utf-8")).get("packages")
        if not isinstance(pk, list):
            raise ValueError("no package list")
    except (ValueError, UnicodeDecodeError, zlib.error, AttributeError, RecursionError) as e:
        return [], [f"cargo auditable data not readable: {path[:200]} ({str(e)[:80]})"]
    out, seen = [], set()
    for p in pk[:MAX_PER_FILE]:
        if not isinstance(p, dict) or p.get("source") != "crates.io":
            continue
        name, ver = str(p.get("name") or ""), str(p.get("version") or "")
        if not _NAME.match(name) or not _VER.match(ver) or (name, ver) in seen:
            continue
        seen.add((name, ver))
        build = p.get("kind") == "build"
        out.append({"class": "ecosystem", "ecosystem": "crates.io", "name": name, "version": ver, "path": path,
                    "detection": "cargo auditable", "extra": {"binary": path, "build": build}})
    return out, []


def _cargo(text: str) -> list:
    """Cargo.lock [[package]] tables: crates from a registry (local path and git crates have no crates.io data)."""
    out, cur = [], None
    for line in text.splitlines() + ["[[package]]"]:
        line = line.strip()
        if line == "[[package]]" or (line.startswith("[") and cur is not None):
            if cur and cur.get("name") and cur.get("version") and cur.get("source", "").startswith("registry+"):
                out.append((cur["name"], cur["version"], False, None))
            cur = {} if line == "[[package]]" else None
            continue
        m = re.match(r'^(name|version|source)\s*=\s*"([^"]*)"$', line)
        if m and cur is not None:
            cur[m.group(1)] = m.group(2)
    return out


def _composer(d: dict) -> list:
    out = []
    for sect, dev in (("packages", False), ("packages-dev", True)):
        for p in d.get(sect) or []:
            name, ver = str(p.get("name") or ""), str(p.get("version") or "")
            if re.match(r"^v\d", ver):
                ver = ver[1:]
            out.append((name, ver, dev, None))
    return out


def _npm(d: dict) -> list:
    out = []
    pk = d.get("packages")
    if isinstance(pk, dict):  # lockfileVersion 2 and 3
        for key, p in pk.items():
            if "node_modules/" not in key or not isinstance(p, dict) or p.get("link"):
                continue
            sub = key[key.index("node_modules/") + len("node_modules/"):]
            name = str(p.get("name") or key.rsplit("node_modules/", 1)[1])
            out.append((name, str(p.get("version") or ""), p.get("dev"), sub))
        return out

    def walk(deps: dict, prefix: str, depth: int):  # lockfileVersion 1: nested 'dependencies'
        if depth > 40:
            return
        for name, p in (deps or {}).items():
            if not isinstance(p, dict):
                continue
            sub = prefix + name
            out.append((name, str(p.get("version") or ""), p.get("dev"), sub))
            walk(p.get("dependencies") or {}, sub + "/node_modules/", depth + 1)
    walk(d.get("dependencies") or {}, "", 0)
    return out


def _yarn(text: str) -> list:
    """yarn.lock v1 ('version "1.2.3"') and berry ('version: 1.2.3'); entries are hoisted, so name is the path."""
    out, names = [], None
    for line in text.splitlines():
        if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
            first = line.rstrip()[:-1].split(",")[0].strip().strip('"')
            at = first.rfind("@")
            names = first[:at] if at > 0 else None
            if names and "@npm:" in first:  # berry: 'name@npm:^1.0.0'
                names = first[:first.index("@npm:")] if first.index("@npm:") > 0 else names
            continue
        m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?\s*$', line)
        if m and names:
            if not m.group(1).startswith("0.0.0-use.local"):
                out.append((names, m.group(1), None, None))
            names = None
    return out
