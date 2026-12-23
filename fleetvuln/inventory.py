"""Inventory model, parsing and ingestion (R-INV-*).

Two first-class component classes:

* ``package``      -- from dpkg/rpm/apk with the package manager's version.
* ``source-build`` -- software outside package management (``/usr/local``,
  ``/opt``, custom prefixes, vendored), with upstream identity, version, path
  and *how it was detected*.

plus ``kernel`` (the *running* kernel, which is what matters until reboot),
``ecosystem`` (language dependencies) and ``firmware``/``image``.

Inputs (R-INV-5): the POSIX-sh collector output (pushed over HTTP, pulled over
SSH, or run inside a container image) and JSON manifests supplied by an
operator or the AI agent.  Collector output is parsed on the server so the
script that runs on legacy hosts stays dumb and small.
"""
from __future__ import annotations

import fnmatch
import json
import os
import ipaddress
import re
from datetime import date, datetime, timedelta, timezone
from typing import Any, Optional

from .db import Actor, Database, dumps, loads, now, parse_ts
from .versions import _tokens as _version_tokens
from .versions import compare

DATA = os.path.join(os.path.dirname(__file__), "data")


def _load(name: str) -> dict:
    with open(os.path.join(DATA, name), encoding="utf-8") as f:
        d = json.load(f)
    d.pop("_comment", None)
    return d


DISTROS = _load("distros.json")
KNOWN = _load("known_components.json")

KERNEL_SOURCES = {"linux", "kernel"}
KERNEL_BINARY_RE = re.compile(r"^(linux-image-|kernel$|kernel-core$|kernel-uek$|kernel-default$|linux-(lts|virt|edge|rpi)$)")


class InventoryError(ValueError):
    pass


# --------------------------------------------------------------------------- identity helpers

def upstream_identity(name: str) -> dict:
    """Map any name (probe name, package name, alias) to the known upstream entry."""
    n = (name or "").lower()
    if n in KNOWN:
        e = KNOWN[n]
        up = e.get("upstream", n)
        base = KNOWN.get(up, e)
        return {"upstream": up, "cpe": e.get("cpe") or base.get("cpe", []),
                "cna": e.get("cna") or base.get("cna", []), "names": base.get("names", []) + e.get("names", [])}
    for k, e in KNOWN.items():
        if n in e.get("names", []):
            up = e.get("upstream", k)
            return {"upstream": up, "cpe": e.get("cpe", []), "cna": e.get("cna", []), "names": e.get("names", [])}
    return {"upstream": n, "cpe": [], "cna": [], "names": []}


def normalize_source_name(src: str) -> str:
    """Kernel signing wrappers carry the real source in their name."""
    s = src
    if s.startswith("linux-signed"):
        rest = s[len("linux-signed"):].lstrip("-")
        s = "linux" if not rest or re.match(r"^(amd64|arm64|i386|armhf|ppc64el|s390x)$", rest) else "linux-" + rest
    return s


# --------------------------------------------------------------------------- distro resolution

def resolve_distro(os_id: str, version: str, id_like: str = "", codename: str = "") -> dict:
    """Return distro facts: family, pkg type, ecosystems (patterns), lineage, eol."""
    os_id = (os_id or "").lower()
    entry = DISTROS.get(os_id)
    if entry and not (version or "").strip() and codename:
        # rolling/testing releases carry only a codename (e.g. Debian 'forky/sid')
        version = (entry.get("codenames") or {}).get(codename.lower(), "")
    if entry is None:
        for like in (id_like or "").split():
            if like in DISTROS:
                entry = dict(DISTROS[like])
                entry["lineage_from"] = like
                break
    if entry is None:
        return {"family": "unknown", "pkg": None, "match": "source", "ecosystems": [], "lineage": None, "eol": None,
                "eol_date": None}
    version = (version or "").strip()
    parts = re.findall(r"\d+", version)
    major = parts[0] if parts else ""
    minor = parts[1] if len(parts) > 1 else "0"
    lineage = entry.get("lineage_from")
    patterns = []
    if "old_style" in entry and version[:3] in entry["old_style"]:
        patterns.append(entry["old_style"][version[:3]])
    src_entry = DISTROS.get(lineage, {}) if lineage and not entry.get("ecosystems") else entry
    for p in src_entry.get("ecosystems", []) if major else []:
        patterns.append(p.format(major=major, minor=minor, version=version))
    eol_table = entry.get("eol", {})
    eol_date = eol_table.get(version) or eol_table.get(f"{major}.{minor}") or eol_table.get(major)
    eol = None
    if eol_date:
        eol = date.fromisoformat(eol_date) < datetime.now(timezone.utc).date()
    return {"family": entry["family"], "pkg": entry["pkg"], "match": entry["match"], "ecosystems": patterns,
            "lineage": lineage if patterns and lineage else None, "eol": eol, "eol_date": eol_date,
            "major": major, "minor": minor}


def match_ecosystems(db: Database, patterns: list[str]) -> list[str]:
    """Resolve ecosystem patterns against the ecosystems the feeds actually carry."""
    known = [r["ecosystem"] for r in db.q("SELECT ecosystem FROM ecosystem_stats")]
    out: list[str] = []
    for p in patterns:
        if any(ch in p for ch in "*?["):
            out.extend(sorted(e for e in known if fnmatch.fnmatchcase(e, p)))
        else:
            out.append(p)
    seen = set()
    return [e for e in out if not (e in seen or seen.add(e))]


# --------------------------------------------------------------------------- collector output parsing

def _parse_rpm_source(srpm: str) -> tuple[str, str]:
    """'openssl-3.0.7-25.el9_3.src.rpm' -> ('openssl', '3.0.7-25.el9_3')."""
    s = srpm.strip()
    if not s or s == "(none)":
        return "", ""
    s = re.sub(r"\.(no)?src\.rpm$", "", s)
    m = re.match(r"^(.*)-([^-]+)-([^-]+)$", s)
    if not m:
        return s, ""
    return m.group(1), f"{m.group(2)}-{m.group(3)}"


MAX_CONTAINERS = 200
MAX_USERS = 200
_WORD = re.compile(r"^[a-z0-9-]{1,40}$")


def _words(s: str) -> list:
    """Fixed words of a collector record (U): anything else is dropped."""
    return [w for w in s.split() if _WORD.match(w)][:20]
GLOBAL_INSTALLS = ("npm-global", "pipx", "pip-user", "cargo-install")
_CTR_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


def _split_rulesets(lines: list) -> tuple:
    """Lines outside 'R begin iptables <family> ... R end', and {family: the lines of its filter table}."""
    rest, out, cur = [], {}, None
    for line in lines:
        if line.startswith("R\t"):
            f = line.split("\t")
            if f[1:3] == ["begin", "iptables"] and len(f) > 3 and f[3] in ("4", "6"):
                cur = int(f[3])
                out[cur] = []
            elif f[1:2] == ["end"]:
                cur = None
            continue
        if cur is not None:
            if line.startswith("X\t") and len(out[cur]) < 40000:
                out[cur].append(line[2:])
            continue
        rest.append(line)
    return rest, out


def _split_containers(lines: list) -> tuple:
    """Host lines, and the 'K begin ... K end' blocks of running containers (collectors since 0.1.x)."""
    top, blocks, cur = [], [], None
    for line in lines:
        if line.startswith("K\t"):
            f = line.split("\t")
            if f[1:2] == ["begin"] and cur is None:
                cur = {"head": f, "lines": []}
            elif f[1:2] == ["end"] and cur is not None:
                blocks.append(cur)
                cur = None
            continue
        (cur["lines"] if cur is not None else top).append(line)
    if cur is not None:  # output cut short: keep what arrived
        blocks.append(cur)
    return top, blocks


def _container_head(f: list) -> Optional[dict]:
    """K begin <name> <image> <image-id> <network-mode> <ports 'ip|port|cport/proto ...'> <networks 'name|ip ...'>
    <workdir> <routing hints>"""
    g = (f + [""] * 10)[:10]
    name = g[2].strip()
    if not _CTR_NAME.match(name):
        return None
    ports = []
    for tok in g[6].split()[:64]:
        p = tok.split("|")
        if len(p) == 3 and p[1].isdigit():
            addr = p[0][:64]
            try:   # /proc spells an IPv6 address out in full: 0000:...:0000 is ::
                addr = ipaddress.ip_address(addr).compressed if ":" in addr else addr
            except ValueError:
                pass
            ports.append({"address": addr or "0.0.0.0", "port": int(p[1]), "container_port": p[2][:32]})
    nets = []
    for tok in g[7].split()[:32]:
        n, _, ip = tok.partition("|")
        if n:
            nets.append({"name": n[:128], "ip": ip[:64]})
    return {"name": name, "image": g[3].strip()[:300], "image_id": g[4].strip()[:100],
            "network_mode": g[5].strip()[:150], "ports": ports, "networks": nets, "workdir": g[8].strip()[:300],
            "routing": [t[:40] for t in g[9].split()[:16]]}


def parse_collector_output(text: str) -> dict:
    """Parse the line-oriented output of collectors/collect.sh into a manifest dict."""
    lines = text.splitlines()
    if not lines or not lines[0].startswith("#fleetvuln-inventory"):
        raise InventoryError("not fleetvuln collector output (missing '#fleetvuln-inventory' header)")
    lines, blocks = _split_containers(lines)
    from . import lockfiles
    lines, locks = lockfiles.split(lines)
    lines, rulesets = _split_rulesets(lines)
    containers, bad = [], []
    for b in blocks[:MAX_CONTAINERS]:
        head = _container_head(b["head"])
        if head is None:
            bad.append((b["head"] + ["", "", ""])[2][:60])
            continue
        head["manifest"] = parse_collector_output("#fleetvuln-inventory\n" + "\n".join(b["lines"]))
        containers.append(head)
    meta: dict[str, str] = {}
    comps: list[dict] = []
    warnings: list[str] = []
    probes: list[dict] = []
    listeners: list[dict] = []
    users: dict = {}
    auth: list[dict] = []
    for ln, line in enumerate(lines[1:], 2):
        if not line.strip():
            continue
        f = line.split("\t")
        t = f[0]
        try:
            if t == "M":
                meta[f[1]] = f[2] if len(f) > 2 else ""
            elif t == "P":
                ptype, name, ver = f[1], f[2], f[3]
                src = f[4] if len(f) > 4 else ""
                arch = f[5] if len(f) > 5 else ""
                c = {"class": "package", "pkg_type": ptype, "name": name, "version": ver, "arch": arch,
                     "detection": f"{ptype} database"}
                if ptype == "deb":
                    # dpkg ${Source}: "" | "src" | "src (srcver)"
                    m = re.match(r"^\s*(\S+)(?:\s+\((.+)\))?", src or "")
                    c["source_name"] = m.group(1) if m else name
                    c["source_version"] = (m.group(2) if m and m.group(2) else ver)
                    if len(f) > 6 and f[6].strip():  # collectors since 0.1.5: where the package comes from (#45)
                        c["extra"] = {"maintainer": f[6].strip()[:200]}
                elif ptype == "rpm":
                    sn, sv = _parse_rpm_source(src)
                    c["source_name"], c["source_version"] = sn or name, sv or ver
                    if ":" not in ver and len(f) > 6 and f[6] not in ("", "(none)", "0"):
                        c["version"] = f"{f[6]}:{ver}"
                    if len(f) > 7 and f[7].strip() not in ("", "(none)"):
                        c["extra"] = {"vendor": f[7].strip()[:200]}
                elif ptype == "apk":
                    c["source_name"] = src or name
                    c["source_version"] = ver
                comps.append(c)
            elif t == "B":
                if len(probes) >= MAX_PROBES:
                    continue
                probes.append({"probe": f[1][:64], "path": f[2][:MAX_FIELD], "owner": f[3][:MAX_FIELD] if len(f) > 3 else "",
                               "output": f[4][:MAX_PROBE_OUTPUT] if len(f) > 4 else ""})
            elif t == "C":
                comps.append({"class": f[6] if len(f) > 6 and f[6] else "source-build", "name": f[1],
                              "version": f[2], "path": f[3] if len(f) > 3 else "",
                              "cpe": f[4] if len(f) > 4 else "", "detection": f[5] if len(f) > 5 and f[5] else "host manifest"})
            elif t == "L":
                c = {"class": "ecosystem", "ecosystem": f[1], "name": f[2], "version": f[3],
                     "path": f[4] if len(f) > 4 else "", "detection": "language package metadata"}
                if len(f) > 6 and f[6].strip():  # an application's extension, found by its profile
                    c["detection"] = f"app profile {f[6].strip()[:40]} (extension)"
                    c["extra"] = {"app": f[6].strip()[:40], "title": f[5].strip()[:200]}
                elif len(f) > 7 and f[7].strip() in GLOBAL_INSTALLS:  # a globally installed tool or its dependency
                    c["detection"] = f"global install ({f[7].strip()})"
                    c["extra"] = {"install": f[7].strip()}
                comps.append(c)
            elif t == "S":
                if len(listeners) < MAX_LISTENERS:
                    listeners.append({"proto": f[1][:8], "address": f[2][:64], "port": int(f[3]),
                                      "exe": f[4][:MAX_FIELD] if len(f) > 4 and f[4] != "-" else "",
                                      "process": f[5][:64] if len(f) > 5 and f[5] != "-" else "",
                                      "package": f[6][:200] if len(f) > 6 and f[6] != "-" else "",
                                      "user": f[7][:64] if len(f) > 7 and f[7] != "-" else ""})
            elif t == "U":
                if len(users) < MAX_USERS and len(f) > 2:
                    users[f[1][:64]] = {"uid": int(f[2]) if f[2].isdigit() else None,
                                        "what": _words(f[3] if len(f) > 3 else "")}
            elif t == "A":
                from . import noauth
                c = noauth.component(f)
                if c is None:
                    warnings.append(f"line {ln}: unknown service or state in an authentication check")
                else:
                    auth.append(c)
            elif t == "W":
                warnings.append(f[1] if len(f) > 1 else "")
        except (IndexError, ValueError):
            warnings.append(f"line {ln}: malformed record ({t})")
    if auth:
        from . import noauth
        comps.extend(noauth.merge(auth))
    if rulesets or any(meta.get(f"fact.firewall.v{f}") == "none" for f in (4, 6)):
        from . import firewall
        absent = {f for f in (4, 6) if meta.get(f"fact.firewall.v{f}") == "none"}
        parsed = {f: firewall.parse(r) for f, r in rulesets.items()}
        for fam, fw in parsed.items():
            if fw is None:
                warnings.append(f"firewall: the IPv{fam} filter table could not be read (cut short?)")
        parsed = {f: fw for f, fw in parsed.items() if fw is not None}
        for x in listeners:
            st = firewall.listener_state(x, parsed, absent)
            if st:
                x["firewall"] = st
        # the OUTPUT chain: may the host (and each user behind a service) connect out, and to the metadata service
        if 4 in parsed or 4 in absent:
            for u in users.values():
                u["what"] = u["what"] + [w for w in firewall.egress(parsed.get(4), 4 in absent, u["uid"])
                                         if w not in u["what"]]
            host_words = firewall.egress(parsed.get(4), 4 in absent)
            if host_words:
                meta["fact.firewall.egress"] = " ".join(host_words)
    for lk in locks:
        found, warns = lockfiles.components(lk)
        comps.extend(found)
        warnings.extend(warns)
    packages = _PackageIndex(c for c in comps if c["class"] == "package")
    for p in probes:
        found = probe_components(p, packages)
        comps.extend(found)
        if not found and p["owner"] in ("", "-") and probe_version(p) is None:
            warnings.append(f"unparsed probe {p['probe']} at {p['path']}: {p['output'][:120]}")
    if bad:
        warnings.append(f"containers with an unusable name skipped: {', '.join(bad[:10])}")
    if len(blocks) > MAX_CONTAINERS:
        warnings.append(f"more than {MAX_CONTAINERS} containers: the rest are not inventoried")
    out = {
        "host": {"machine_id": meta.get("machine_id", ""), "hostname": meta.get("hostname", ""),
                 "fqdn": meta.get("fqdn", ""), "addresses": [a for a in meta.get("addresses", "").split() if a]},
        "os": {"id": meta.get("os.id", ""), "version_id": meta.get("os.version_id", ""),
               "id_like": meta.get("os.id_like", ""), "pretty": meta.get("os.pretty", ""),
               "codename": meta.get("os.codename", "")},
        "arch": meta.get("arch", ""),
        "kernel": {"release": meta.get("kernel.release", ""), "version": meta.get("kernel.version", "")},
        "facts": {k[5:]: v for k, v in meta.items() if k.startswith("fact.")},
        "collector": {"version": meta.get("collector.version", ""), "user": meta.get("collector.user", ""),
                      "collected_at": meta.get("collected_at", "")},
        "components": comps,
        "warnings": warnings,
        "probes": probes,
        # collectors since 0.1.6: what listens, and on which addresses the host is reachable
        "exposure": {"listeners": listeners, "addresses": [a for a in meta.get("addresses", "").split() if a],
                     "users": users}
        if meta.get("exposure") == "1" else None,
    }
    if blocks:
        out["containers"] = containers
    return out


def probe_version(p: dict) -> Optional[str]:
    entry = KNOWN.get(p["probe"])
    if not entry or not entry.get("regex"):
        return None
    for line in p.get("output", "").split(" || "):
        m = re.search(entry["regex"], line)
        if m:
            return m.group(1).rstrip(".")
    return None


# "built with OpenSSL 3.3.2 ..." + "--with-openssl=<dir>"  -> the library is compiled into the binary
_EMBEDDED_TLS = re.compile(r"built with (OpenSSL|LibreSSL|BoringSSL)\s+([0-9][0-9A-Za-z.\-]*)")
_VENDORED_TLS = re.compile(r"--with-(?:openssl|libressl|boringssl)=")


def embedded_components(p: dict) -> list[dict]:
    """Libraries statically linked into a probed binary (vendored at build time).

    A dynamically linked library is the system package and already covered; only a library the build
    explicitly vendored (``--with-openssl=<source dir>``) is invisible to the package database."""
    out = p.get("output", "")
    m = _EMBEDDED_TLS.search(out)
    if not m or not _VENDORED_TLS.search(out):
        return []
    name = m.group(1).lower()
    return [{"class": "source-build", "name": name, "version": m.group(2).rstrip("."), "path": p["path"],
             "detection": f"statically linked into {p['path']} (build string: built with {m.group(1)} {m.group(2)}, "
                          f"vendored via --with-{name}=)",
             "extra": {"embedded_in": p["path"], "probe": p["probe"]}}]


def _upstream_of_package_version(c: dict) -> str:
    v = c.get("version") or ""
    v = v.split(":", 1)[1] if re.match(r"^\d+:", v) else v
    if "+really" in v:  # Debian/Ubuntu convention for a revert to an older upstream: 5.6.1+really5.4.5
        v = v.split("+really", 1)[1]
    if c.get("pkg_type") == "apk":
        v = re.sub(r"-r\d+$", "", v)
    elif "-" in v:
        v = v.rsplit("-", 1)[0]
    m = re.match(r"[0-9][0-9A-Za-z.]*", v)
    return m.group(0) if m else v


MAX_PROBES = 5000
MAX_LISTENERS = 300
MAX_PROBE_OUTPUT = 1500  # the collector itself sends at most 1500 characters


class _PackageIndex(list):
    """Package list with a name index: owner lookups stay linear on hostile inventories."""

    def __init__(self, it):
        super().__init__(it)
        self.by_name: dict = {}
        for c in self:
            self.by_name.setdefault(c["name"], c)


def _owning_package(owner: str, packages: list[dict]) -> Optional[dict]:
    names = [o.strip() for o in owner.split(",") if o.strip()][:16]  # dpkg -S may list several packages
    idx = getattr(packages, "by_name", None)
    if idx is not None:
        for o in names:
            c = idx.get(o) or idx.get(o.split(":")[0])
            if c is not None:
                return c
            # rpm NVR / apk name-version: try every '-'-separated prefix as a package name
            parts = o.split("-")
            for i in range(len(parts) - 1, 0, -1):
                c = idx.get("-".join(parts[:i]))
                if c is not None and _upstream_of_package_version(c) in o:
                    return c
        return None
    for c in packages:
        for o in names:
            if o == c["name"] or o.split(":")[0] == c["name"]:
                return c
            if o.startswith(c["name"] + "-") and _upstream_of_package_version(c) in o:  # rpm NVR / apk name-ver
                return c
    return None


def _release_line(v: str) -> tuple:
    """major.minor of an upstream version (numeric tokens only)."""
    nums = [t for t in _version_tokens(v) if t.isdigit()]
    return tuple(int(t) for t in nums[:2])


def _versions_compatible(a: str, b: str) -> bool:
    """Same upstream version, allowing one to be a more precise form of the other (bash 5.1 vs 5.1.16)."""
    if a and b and (a in b or b in a):
        return True
    ta, tb = _version_tokens(a), _version_tokens(b)
    n = min(len(ta), len(tb))
    return n > 0 and ta[:n] == tb[:n]


def _supersede_siblings(pkg: dict, patterns: list, packages: list, path: str, version: str) -> None:
    """The rest of the replaced install: packages of the same source and version named in the product's
    superseded_siblings (metapackage, configuration, dynamic modules the new build does not load)."""
    if not patterns:
        return
    src, srcv = pkg.get("source_name") or pkg["name"], pkg.get("source_version") or pkg.get("version")
    for c in packages:
        if c is pkg or (c.get("source_name") or c["name"]) != src or (c.get("source_version") or c.get("version")) != srcv:
            continue
        n = c["name"]
        if any(n == w or (w.endswith("*") and n.startswith(w[:-1])) for w in patterns):
            c.setdefault("extra", {}).setdefault("superseded_by_binary",
                                                 {"path": path, "version": version, "via": pkg["name"]})


def probe_components(p: dict, packages: Optional[list] = None) -> list[dict]:
    """Components derived from one binary probe.

    * not owned by any package -> a source build;
    * owned by a package whose version it contradicts -> rebuilt/replaced in place: the binary's own
      version is what runs, and the package component is marked superseded (its data no longer applies);
    * either way, libraries the build vendored statically become components of their own.
    """
    owner = p.get("owner", "")
    version = probe_version(p)
    ident = upstream_identity(p["probe"])
    entry = KNOWN.get(p["probe"]) or {}
    out: list[dict] = []
    if owner in ("", "-"):
        if entry.get("regex"):
            out.append({"class": "source-build", "name": ident["upstream"], "version": version or "",
                        "path": p["path"], "detection": f"binary probe '{entry['probe']}' (not owned by any package)",
                        "extra": {"probe_output": p.get("output", "")[:300]}})
    else:
        pkg = _owning_package(owner, packages or [])
        pv = _upstream_of_package_version(pkg) if pkg is not None else ""
        if pkg is not None and version and pv and not _versions_compatible(version, pv):
            same_product = upstream_identity(pkg.get("source_name") or pkg["name"])["upstream"] == ident["upstream"]
            probe = entry.get("probe", p["probe"])
            newer, confident = compare("generic", version, pv)
            if same_product and not (newer > 0 and confident and _release_line(version) != _release_line(pv)):
                # Binary reports an older, incomparable, or only patch-level-newer version than its package
                # (pre-release snapshots; distro-patched builds keeping the original string; distributions that
                # ship upstream patch levels on top of the base version, e.g. a bash X.Y.N package reporting X.Y.N+2):
                # packaging, not a rebuild.  A rebuild is assumed only when the major.minor release line moves
                # up.  The package verdict, including backports, stays authoritative; the mismatch is reported.
                pkg.setdefault("extra", {})["binary_version_mismatch"] = {
                    "path": p["path"], "binary_version": version, "package_upstream": pv}
            elif same_product:
                out.append({"class": "source-build", "name": ident["upstream"], "version": version, "path": p["path"],
                            "detection": f"binary self-report '{probe}' says {version}, but owning package "
                                         f"{pkg['name']} is {pkg['version']}: rebuilt or replaced in place",
                            "extra": {"probe_output": p.get("output", "")[:300], "drift_from_package": pkg["name"],
                                      "package_version": pkg["version"]}})
                pkg.setdefault("extra", {})["superseded_by_binary"] = {"path": p["path"], "version": version}
                _supersede_siblings(pkg, entry.get("superseded_siblings") or [], packages or [], p["path"], version)
            else:
                # an application package shipping its own copy (e.g. an interpreter): the distro does not
                # track that copy; the package itself is still evaluated normally
                out.append({"class": "source-build", "name": ident["upstream"], "version": version, "path": p["path"],
                            "detection": f"bundled inside package {pkg['name']} {pkg['version']} "
                                         f"(binary self-report '{probe}')",
                            "extra": {"probe_output": p.get("output", "")[:300], "bundled_in_package": pkg["name"]}})
    out.extend(embedded_components(p))
    return out


# --------------------------------------------------------------------------- kernel

def running_kernel_component(os_info: dict, distro: dict, kernel: dict, packages: list[dict]) -> Optional[dict]:
    """Derive the *running* kernel as a component.

    Distro kernels are mapped to the package that provides the running image
    (so the distro strategy and backport data apply).  If no package provides
    it, the kernel is treated as a source build (custom kernel) and compared
    against upstream ranges.
    """
    rel = kernel.get("release") or ""
    if not rel:
        return None
    kver = kernel.get("version") or ""
    pkg = None
    newest = None
    kernel_pkgs = [c for c in packages if KERNEL_BINARY_RE.match(c["name"])]
    if distro.get("pkg") == "deb":
        for c in kernel_pkgs:
            if c["name"] == f"linux-image-{rel}" or c["name"] == f"linux-image-{rel}-unsigned":
                pkg = c
    elif distro.get("pkg") == "rpm":
        base = re.sub(r"\.(x86_64|i[3-6]86|aarch64|ppc64le|s390x|noarch)$", "", rel)
        for c in kernel_pkgs:
            vr = c["version"].split(":", 1)[-1]
            if vr == base:
                pkg = c
    elif distro.get("pkg") == "apk":
        m = re.match(r"^(\d+\.\d+\.\d+)-(\d+)-(\w+)$", rel)
        if m:
            for c in kernel_pkgs:
                if c["name"] == f"linux-{m.group(3)}" and c["version"] == f"{m.group(1)}-r{m.group(2)}":
                    pkg = c
    if kernel_pkgs:
        from .versions import compare
        scheme = {"deb": "dpkg", "rpm": "rpm", "apk": "apk"}.get(distro.get("pkg") or "", "generic")
        for c in kernel_pkgs:
            v = c.get("source_version") or c["version"]
            if newest is None or compare(scheme, v, newest["v"])[0] > 0:
                newest = {"name": c["name"], "v": v}
    upstream_ver = re.match(r"^(\d+\.\d+(?:\.\d+)?)", rel)
    extra = {"uname_r": rel, "uname_v": kver}
    if pkg:
        sv = pkg.get("source_version") or pkg["version"]
        if pkg.get("pkg_type") == "deb" and pkg.get("version"):
            sv = pkg["version"]  # signed wrapper source versions differ; the binary version is authoritative
        if newest and newest["v"] != sv:
            from .versions import compare
            scheme = {"deb": "dpkg", "rpm": "rpm", "apk": "apk"}[pkg["pkg_type"]]
            if compare(scheme, newest["v"], sv)[0] > 0:
                extra["reboot_pending"] = True
                extra["newest_installed"] = newest
        src = normalize_source_name(pkg.get("source_name") or pkg["name"])
        if pkg["pkg_type"] == "rpm":
            src = pkg["name"] if pkg["name"] != "kernel-core" else "kernel"
        return {"class": "kernel", "name": src, "version": sv, "pkg_type": pkg["pkg_type"],
                "source_name": src, "source_version": sv,
                "upstream": "linux_kernel", "cpe": "linux:linux_kernel",
                "detection": f"running kernel (uname -r {rel}) provided by package {pkg['name']}",
                "extra": extra}
    return {"class": "kernel", "name": "linux", "version": upstream_ver.group(1) if upstream_ver else rel,
            "upstream": "linux_kernel", "cpe": "linux:linux_kernel",
            "detection": f"running kernel (uname -r {rel}); no package provides it: treated as a custom/source build",
            "extra": dict(extra, custom=True)}


# --------------------------------------------------------------------------- ingestion

def component_key(c: dict) -> str:
    cls = c["class"]
    if cls == "package":
        return f"package:{c.get('pkg_type', '')}:{c['name']}:{c.get('arch', '')}"
    if cls == "kernel":
        return "kernel:running"
    return f"{cls}:{c.get('ecosystem') or ''}:{c['name']}:{c.get('path') or ''}"


def _enrich_component(c: dict) -> dict:
    c = dict(c)
    c.setdefault("version", "")
    if c["class"] in ("source-build", "firmware", "kernel", "application") or (
            c["class"] == "package" and not c.get("source_name")):
        ident = upstream_identity(c.get("upstream") or c["name"])
        c.setdefault("upstream", ident["upstream"])
        if not c.get("cpe") and ident["cpe"]:
            c["cpe"] = ident["cpe"][0]
    if c["class"] == "package":
        ident = upstream_identity(c.get("source_name") or c["name"])
        c.setdefault("upstream", ident["upstream"])
    return c


def resolve_host_id(db: Database, manifest: dict, host_id: Optional[str] = None) -> str:
    h = manifest.get("host", {}) or {}
    machine_id = (h.get("machine_id") or "").strip()
    hid = host_id or h.get("id") or ""
    if not hid and machine_id:
        r = db.one("SELECT id FROM hosts WHERE machine_id=?", (machine_id,))
        hid = r["id"] if r else ""
    if not hid:
        hid = h.get("hostname") or machine_id
    if not hid:
        raise InventoryError("cannot determine host identity: give host_id, host.id, machine_id or hostname")
    if len(hid) > 253 or not hid.isprintable():
        raise InventoryError("host identity must be printable and at most 253 characters")
    return hid


# what a push collector (inventory-only token) may assert about its host: observations, not decisions
PUSH_FACTS_ALLOWED = {"container", "cloud", "privesc"}
PUSH_FACT_PREFIXES_ALLOWED = ("kmod.", "nginx.", "php.", "apps.", "firewall.")  # observations of the host's own state


def restrict_push_manifest(manifest: dict) -> dict:
    """Strip everything an inventory-only token must not decide: host id, labels, groups, kind (policy
    selection), EOL / Ubuntu Pro overrides and other facts, origin/mode (which components get replaced)."""
    m = dict(manifest)
    h = dict(m.get("host") or {})
    for k in ("id", "labels", "groups", "kind"):
        h.pop(k, None)
    m["host"] = h
    m["facts"] = {k: v for k, v in (m.get("facts") or {}).items()
                  if k in PUSH_FACTS_ALLOWED or k.startswith(PUSH_FACT_PREFIXES_ALLOWED)}
    m.pop("origin", None)
    m.pop("mode", None)
    if isinstance(m.get("containers"), list):  # what runs on this host: its containers' own inventories
        m["containers"] = [dict(c, manifest=restrict_push_manifest(c["manifest"])) for c in m["containers"]]
    return m


_COMP_COLS = ("class", "name", "version", "pkg_type", "source_name", "source_version", "ecosystem", "upstream", "cpe",
              "path", "detection", "arch", "extra")
_HOST_MATERIAL = ("os_id", "os_version", "os_codename", "os_family", "eol", "distro_ecosystems", "arch",
                  "kernel_release", "kernel_version")


def _was_stale(db: Database, old) -> bool:
    """A host returning from staleness needs a full pass (its verdicts on later deltas were 'unknown')."""
    if not old["last_inventory_at"]:
        return True
    from .policy import load_policy
    return host_is_stale(old, int(load_policy(db)["defaults"].get("stale_inventory_days", 7)))


def _clean_exposure(exp) -> Optional[dict]:
    """Listeners and addresses as stored: bounded, typed (a JSON manifest is client input)."""
    if not isinstance(exp, dict):
        return None
    out = []
    for x in (exp.get("listeners") or [])[:MAX_LISTENERS] if isinstance(exp.get("listeners"), list) else []:
        if not isinstance(x, dict):
            continue
        try:
            port = int(x.get("port"))
        except (TypeError, ValueError):
            continue
        out.append({"proto": str(x.get("proto") or "")[:8], "address": str(x.get("address") or "")[:64], "port": port,
                    "exe": str(x.get("exe") or "")[:MAX_FIELD], "process": str(x.get("process") or "")[:64],
                    "package": str(x.get("package") or "")[:200], "user": str(x.get("user") or "")[:64],
                    "firewall": x.get("firewall") if x.get("firewall") in ("filtered", "open", "unknown") else ""})
    addrs = exp.get("addresses") if isinstance(exp.get("addresses"), list) else []
    users = {}
    for name, u in list((exp.get("users") or {}).items())[:MAX_USERS] if isinstance(exp.get("users"), dict) else []:
        if isinstance(u, dict):
            uid = u.get("uid")
            users[str(name)[:64]] = {"uid": uid if isinstance(uid, int) and not isinstance(uid, bool) else None,
                                     "what": _words(" ".join(str(w) for w in u.get("what") or []
                                                             if isinstance(u.get("what"), list)))}
    return {"listeners": out, "addresses": [str(a)[:64] for a in addrs[:64]], "users": users}


def _facts_core(facts_json: Optional[str]) -> dict:
    """Facts that can change a verdict (collector diagnostics excluded)."""
    f = loads(facts_json, {}) or {}
    return {k: v for k, v in f.items() if k not in ("collector_warnings", "collector", "exposure", "containers")}


def ingest(db: Database, manifest: dict, actor: Actor, host_id: Optional[str] = None,
           origin: str = "collector", mode: str = "replace") -> dict:
    """Store one host's inventory.  ``mode=replace`` replaces only components
    from the same ``origin`` (so an AI-declared source build survives the next
    collector run); ``merge`` upserts the given components only.
    """
    h = manifest.get("host", {}) or {}
    osi = manifest.get("os", {}) or {}
    machine_id = (h.get("machine_id") or "").strip()
    hid = resolve_host_id(db, manifest, host_id)
    distro = resolve_distro(osi.get("id", ""), osi.get("version_id", ""), osi.get("id_like", ""), osi.get("codename", ""))
    comps_in = [_enrich_component(c) for c in manifest.get("components", [])]
    pkgs = [c for c in comps_in if c["class"] == "package"]
    kern = manifest.get("kernel") or {}
    mfacts = manifest.get("facts", {}) or {}
    old_kind = None
    if hid:
        r0 = db.one("SELECT kind FROM hosts WHERE id=?", (hid,))
        old_kind = r0["kind"] if r0 else None
    in_container = str(mfacts.get("container", "")) == "1" or (h.get("kind") or old_kind) == "image"
    if in_container:
        # a container shares the host's kernel and DMI identity: neither belongs to this inventory
        kern = {}
        if machine_id.startswith("dmi-"):
            machine_id = ""
    kc = running_kernel_component(osi, distro, kern, pkgs) if kern.get("release") else None
    if kc:
        comps_in.append(_enrich_component(kc))
    warnings = list(manifest.get("warnings", []))
    ts = now()
    with db.tx() as c:
        old = c.execute("SELECT * FROM hosts WHERE id=?", (hid,)).fetchone()
        if old and machine_id and old["machine_id"] and old["machine_id"] != machine_id:
            warnings.append(f"machine-id changed ({old['machine_id']} -> {machine_id}): reinstalled or cloned host?")
        if machine_id:
            dup = c.execute("SELECT id FROM hosts WHERE machine_id=? AND id<>?", (machine_id, hid)).fetchall()
            if dup:
                warnings.append("machine-id shared with " + ", ".join(r["id"] for r in dup) +
                                ": cloned image? identities are kept separate by host id")
        facts = loads(old["facts"], {}) if old else {}
        exp = _clean_exposure(manifest.get("exposure"))
        if exp is not None:  # a collector that reports exposure reports all of it: drop what it no longer sees
            facts = {k: v for k, v in facts.items() if not k.startswith(("kmod.", "nginx.", "php.", "apps.", "firewall."))
                     and k not in ("cloud", "privesc")}
            facts["exposure"] = dict(exp, at=now())
        elif manifest.get("collector"):
            facts.pop("exposure", None)  # collected without it (FV_EXPOSURE=0, an older collector)
        facts.update(manifest.get("facts", {}) or {})
        facts["collector_warnings"] = warnings
        if manifest.get("collector"):
            facts["collector"] = manifest["collector"]
        if kc and kc.get("extra", {}).get("reboot_pending"):
            facts["reboot_pending"] = kc["extra"]["newest_installed"]
        else:
            facts.pop("reboot_pending", None)
        eol = distro["eol"]
        if facts.get("eol_override") is not None:
            eol = bool(facts["eol_override"])
        # a new seq only when something correlation depends on changed (decided below): an unchanged daily
        # inventory must not force a full re-correlation of the host
        seq = old["seq"] if old else db.next_seq()
        keep_mid = old["machine_id"] if old and not in_container else None
        row = dict(name=h.get("hostname") or (old["name"] if old else hid), machine_id=machine_id or keep_mid,
                   os_id=osi.get("id") or None, os_version=osi.get("version_id") or None,
                   os_codename=osi.get("codename") or None, os_pretty=osi.get("pretty") or None,
                   os_family=distro["family"], eol=None if eol is None else int(eol),
                   distro_ecosystems=dumps({"patterns": distro["ecosystems"], "lineage": distro["lineage"],
                                            "pkg": distro["pkg"], "match": distro["match"], "eol_date": distro["eol_date"]}),
                   arch=manifest.get("arch") or None, kernel_release=kern.get("release") or None,
                   kernel_version=kern.get("version") or None, facts=dumps(facts),
                   last_inventory_at=ts if (mode == "replace" or not old) else old["last_inventory_at"],
                   inventory_source=origin if (mode == "replace" or not old) else old["inventory_source"], last_collect_error=None, updated_at=ts, seq=seq)
        if osi.get("id") is None and old:
            for k in ("os_id", "os_version", "os_codename", "os_pretty", "os_family", "eol", "distro_ecosystems"):
                row[k] = old[k]
        if old:
            sets = ", ".join(f"{k}=?" for k in row)
            c.execute(f"UPDATE hosts SET {sets} WHERE id=?", (*row.values(), hid))
        else:
            row.update(id=hid, created_at=ts, labels=dumps(h.get("labels", {})), groups_=dumps(h.get("groups", [])),
                       kind=h.get("kind", "host"))
            cols = ", ".join(row)
            c.execute(f"INSERT INTO hosts({cols}) VALUES({', '.join('?' * len(row))})", tuple(row.values()))
        for a in [h.get("hostname"), h.get("fqdn")] + list(h.get("addresses", [])):
            if a:
                c.execute("INSERT OR IGNORE INTO host_aliases(host_id, alias, kind) VALUES(?,?,?)",
                          (hid, a, "address" if re.match(r"^[0-9a-fA-F.:]+$", a) and any(ch.isdigit() for ch in a) else "name"))
        material = old is None or any(old[k] != row[k] for k in _HOST_MATERIAL) or \
            _facts_core(old["facts"]) != _facts_core(row["facts"]) or _was_stale(db, old)
        existing = {r["key"]: r for r in c.execute("SELECT * FROM components WHERE host_id=?", (hid,))}
        seen = set()
        added = changed = 0
        for comp in comps_in:
            k = component_key(comp)
            if k in seen:
                continue
            seen.add(k)
            extra = dict(comp.get("extra", {}) or {})
            extra["origin"] = origin if comp["class"] != "kernel" else "collector"
            vals = (comp["class"], comp["name"], comp.get("version", ""), comp.get("pkg_type"), comp.get("source_name"),
                    comp.get("source_version"), comp.get("ecosystem"), comp.get("upstream"), comp.get("cpe") or None,
                    comp.get("path") or None, comp.get("detection"), comp.get("arch"), dumps(extra))
            if k in existing:
                if existing[k]["version"] != comp.get("version", ""):
                    changed += 1
                if tuple(existing[k][col] for col in _COMP_COLS) != vals:
                    material = True
                c.execute("UPDATE components SET class=?, name=?, version=?, pkg_type=?, source_name=?, source_version=?,"
                          " ecosystem=?, upstream=?, cpe=?, path=?, detection=?, arch=?, extra=? WHERE host_id=? AND key=?",
                          (*vals, hid, k))
            else:
                added += 1
                c.execute("INSERT INTO components(class, name, version, pkg_type, source_name, source_version, ecosystem,"
                          " upstream, cpe, path, detection, arch, extra, host_id, key) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                          (*vals, hid, k))
        removed = 0
        if mode == "replace":
            for k, r in existing.items():
                if k in seen:
                    continue
                r_origin = loads(r["extra"], {}).get("origin", "collector")
                if r_origin == origin or (r["class"] == "kernel" and kc is not None):
                    c.execute("DELETE FROM components WHERE id=?", (r["id"],))
                    removed += 1
        if old is not None and (material or added or removed):
            c.execute("UPDATE hosts SET seq=? WHERE id=?", (db.next_seq(), hid))
        summary = {"host_id": hid, "components": len(seen), "added": added, "changed": changed, "removed": removed,
                   "warnings": warnings, "eol": eol, "distro": distro["family"], "ecosystems": distro["ecosystems"]}
        db.audit(actor, "inventory.submit", "host", hid, None, {k: v for k, v in summary.items() if k != "warnings"},
                 reason=f"origin={origin} mode={mode}")
    if isinstance(manifest.get("containers"), list) and not in_container:
        summary["containers"] = _ingest_containers(db, hid, manifest, actor, origin)
    return summary


def _ingest_containers(db: Database, hid: str, manifest: dict, actor: Actor, origin: str) -> list:
    """Each running container becomes its own inventory, '<host>/<name>' (kind image): its distribution and packages
    are its own, its kernel is the host's. How an attacker can reach it is decided here from what the host shows
    (published ports, shared networks, a web server that may forward) and kept in its facts."""
    from .exposure import container_routes, effective_exposure
    parent = db.one("SELECT * FROM hosts WHERE id=?", (hid,))
    pexp, psrc = effective_exposure(parent)
    pf = loads(parent["facts"], {}) or {}
    ctrs = manifest["containers"]
    routes = container_routes(pf, psrc == "label", ctrs)
    paddrs = ((pf.get("exposure") or {}).get("addresses") or []) if isinstance(pf.get("exposure"), dict) else []
    out = []
    for c in ctrs:
        child = f"{hid}/{c['name']}"
        sub = dict(c["manifest"])
        sub.pop("containers", None)
        sub["host"] = {"hostname": child, "kind": "image", "labels": loads(parent["labels"], {}) or {},
                       "groups": loads(parent["groups_"], []) or []}
        route, why = routes[c["name"]]
        facts = dict(sub.get("facts") or {})
        facts.update({"container": "1", "container.parent": hid, "container.name": c["name"],
                      "container.image": c["image"], "container.image_id": c["image_id"],
                      "container.network": c["network_mode"], "container.workdir": c.get("workdir") or "",
                      "container.routing": " ".join(c.get("routing") or []),
                      "container.ports": " ".join(f"{p['address']}:{p['port']}->{p['container_port']}" for p in c["ports"]),
                      "container.route": route, "container.route_why": why,
                      "container.parent_exposure": pexp, "container.parent_exposure_src": psrc})
        sub["facts"] = facts
        # published ports are its listeners (the process behind each is not visible from the host)
        sub["exposure"] = {"addresses": paddrs, "listeners": [
            {"proto": (p["container_port"].rsplit("/", 1)[-1] if "/" in p["container_port"] else "tcp"),
             "address": p["address"], "port": p["port"]} for p in c["ports"]]}
        sub.setdefault("collector", manifest.get("collector") or {})
        res = ingest(db, sub, actor, host_id=child, origin=origin, mode="replace")
        out.append({"host_id": child, "route": route, "components": res["components"], "warnings": res["warnings"]})
    with db.tx() as c:
        r = c.execute("SELECT facts FROM hosts WHERE id=?", (hid,)).fetchone()
        f = loads(r["facts"], {}) or {}
        f["containers"] = [x["host_id"] for x in out]
        c.execute("UPDATE hosts SET facts=? WHERE id=?", (dumps(f), hid))
    return out


MAX_FIELD = 4096
MAX_COMPONENTS = 200_000
_CTRL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


def _clean(v: Any, field: str) -> Any:
    if isinstance(v, str):
        return _CTRL.sub(" ", v)[:MAX_FIELD]
    if v is None or isinstance(v, (bool, int, float)):
        return v
    raise InventoryError(f"{field}: expected a scalar value")


def validate_manifest(m: Any) -> dict:
    """Structural validation + sanitising of untrusted inventory (types, control characters, sizes)."""
    if not isinstance(m, dict):
        raise InventoryError("manifest must be a JSON object")
    out = dict(m)
    for sect in ("host", "os", "kernel", "facts", "collector"):
        v = m.get(sect)
        if v is None:
            continue
        if not isinstance(v, dict):
            raise InventoryError(f"'{sect}' must be an object")
        cleaned = {}
        for k, x in v.items():
            if sect == "host" and k in ("addresses", "groups") and isinstance(x, list):
                cleaned[k] = [_clean(a, f"host.{k}") for a in x[:256]]
            elif sect == "host" and k == "labels" and isinstance(x, dict):
                cleaned[k] = {str(_clean(a, "host.labels")): _clean(b, "host.labels") for a, b in list(x.items())[:256]}
            elif sect == "collector" and isinstance(x, (dict, list)):
                continue
            else:
                cleaned[str(_clean(k, sect))] = _clean(x, f"{sect}.{k}") if not isinstance(x, list) else \
                    [_clean(a, f"{sect}.{k}") for a in x[:256]]
        out[sect] = cleaned
    comps = m.get("components", [])
    if not isinstance(comps, list):
        raise InventoryError("'components' must be a list")
    if len(comps) > MAX_COMPONENTS:
        raise InventoryError(f"too many components (max {MAX_COMPONENTS})")
    clean_comps = []
    for i, c in enumerate(comps):
        if not isinstance(c, dict):
            raise InventoryError(f"components[{i}] must be an object")
        cc = {}
        for k, x in c.items():
            if k == "extra":
                cc[k] = x if isinstance(x, dict) else {}
            else:
                cc[k] = _clean(x, f"components[{i}].{k}")
        if not isinstance(cc.get("class"), str) or not cc.get("name") or not isinstance(cc.get("name"), str):
            raise InventoryError(f"components[{i}] needs string 'class' and 'name'")
        clean_comps.append(cc)
    out["components"] = clean_comps
    w = m.get("warnings", [])
    out["warnings"] = [str(_clean(x, "warnings")) for x in (w if isinstance(w, list) else [w])[:1000]
                       if isinstance(x, (str, int, float))]
    for k in ("origin", "mode", "arch"):
        if k in m:
            out[k] = _clean(m[k], k)
    if "containers" in m:
        out["containers"] = _validate_containers(m["containers"])
    return out


def _validate_containers(cs: Any) -> list:
    """Running containers of a host, each with its own manifest (no deeper nesting)."""
    if not isinstance(cs, list):
        raise InventoryError("'containers' must be a list")
    out = []
    for i, c in enumerate(cs[:MAX_CONTAINERS]):
        if not isinstance(c, dict) or not isinstance(c.get("name"), str) or not _CTR_NAME.match(c["name"]):
            raise InventoryError(f"containers[{i}] needs a 'name' ([A-Za-z0-9][A-Za-z0-9_.-]*)")
        sub = dict(c.get("manifest") or {})
        sub.pop("containers", None)
        ports = []
        for p in c.get("ports") or [] if isinstance(c.get("ports"), list) else []:
            if isinstance(p, dict) and isinstance(p.get("port"), int):
                ports.append({"address": str(_clean(p.get("address") or "0.0.0.0", "ports"))[:64], "port": p["port"],
                              "container_port": str(_clean(p.get("container_port") or "", "ports"))[:32]})
        nets = [{"name": str(_clean(n.get("name"), "networks"))[:128], "ip": str(_clean(n.get("ip") or "", "networks"))[:64]}
                for n in (c.get("networks") or [] if isinstance(c.get("networks"), list) else [])
                if isinstance(n, dict) and isinstance(n.get("name"), str)]
        out.append({"name": c["name"], "image": str(_clean(c.get("image") or "", "image"))[:300],
                    "image_id": str(_clean(c.get("image_id") or "", "image_id"))[:100],
                    "network_mode": str(_clean(c.get("network_mode") or "", "network_mode"))[:150],
                    "workdir": str(_clean(c.get("workdir") or "", "workdir"))[:300],
                    "routing": [str(_clean(t, "routing"))[:40] for t in (c.get("routing") or [])[:16]
                                if isinstance(t, str)] if isinstance(c.get("routing"), list) else [],
                    "ports": ports[:64], "networks": nets[:32], "manifest": validate_manifest(sub)})
    return out


def parse_inventory_text(text: str) -> dict:
    """Collector output or a JSON manifest -> validated manifest."""
    t = text.lstrip()
    if t.startswith("{"):
        try:
            m = json.loads(t)
        except (ValueError, RecursionError) as e:
            raise InventoryError(f"invalid JSON manifest: {str(e)[:120]}")
        from .sbom import SBOMError, cyclonedx_to_manifest, is_cyclonedx
        if is_cyclonedx(m):
            try:
                m = cyclonedx_to_manifest(m, MAX_COMPONENTS)
            except SBOMError as e:
                raise InventoryError(str(e))
        return validate_manifest(m)
    return validate_manifest(parse_collector_output(text))


def ingest_text(db: Database, text: str, actor: Actor, host_id: Optional[str] = None, origin: str = "collector") -> dict:
    m = parse_inventory_text(text)
    if text.lstrip().startswith("{"):
        return ingest(db, m, actor, host_id=host_id, origin=m.get("origin", "manifest"), mode=m.get("mode", "replace"))
    return ingest(db, m, actor, host_id=host_id, origin=origin)


def host_is_stale(host, stale_days: int) -> bool:
    ts = parse_ts(host["last_inventory_at"])
    if ts is None:
        return True
    return datetime.now(timezone.utc) - ts > timedelta(days=stale_days)
