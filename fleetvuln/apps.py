"""Application profiles: what a web application looks like on disk, where its version is written, where its
extensions live, and how vulnerability records name it (owner, 2026-12-06; format: docs/app-profiles.md).

Profiles are data. The catalog ships in fleetvuln/data/apps/*.app and grows by adding files; an administrator adds
their own in /etc/fleetvuln/apps.d/*.app on the host, together with 'instance <app> <root>' lines. The collector
only executes a fixed set of extractors on them (collectors/collect.sh, "applications"). The server reads the same
files for what the collector does not need: how NVD and CNA records name an application's extensions
(cna-collection, cpe-target-sw, ref-slug, text-kind) and how a request reaches the application (runtime).
"""
from __future__ import annotations

import os
import re
from functools import lru_cache
from typing import Optional

CATALOG = os.path.join(os.path.dirname(__file__), "data", "apps")
DIRECTIVES = {
    # collector side
    "app": 1, "title": 1, "marker": 1, "subdir": 1, "search": 1, "version": 3, "component": 2, "ext": 6,
    "instance": 2,
    # server side
    "runtime": 1, "cna-collection": 2, "cpe-target-sw": 2, "ref-slug": 2, "text-kind": 2,
}
EXTRACTORS = ("php-assign", "php-const", "header", "json", "xml-tag", "line")
RUNTIMES = ("php", "proxy", "static", "unknown")
_PATH = re.compile(r"^(?!/)(?!.*\.\.)[A-Za-z0-9_./*-]{1,200}$")
_FIELD = re.compile(r"^[A-Za-z0-9_ -]{1,60}$")
_NAME = re.compile(r"^[a-z0-9_-]{1,40}$")


class ProfileError(ValueError):
    pass


def parse(text: str, where: str = "profile") -> dict:
    """{app: profile} from profile text. Raises ProfileError on anything the collector could misread."""
    out: dict = {}
    cur = None
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip("\r")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if "'" in line or any(ord(ch) < 32 and ch != "\t" for ch in line):
            raise ProfileError(f"{where}:{n}: quotes and control characters are not allowed")
        f = line.split("\t")
        k = f[0]
        if k not in DIRECTIVES:
            raise ProfileError(f"{where}:{n}: unknown directive '{k}'")
        if len(f) - 1 < DIRECTIVES[k]:
            raise ProfileError(f"{where}:{n}: '{k}' needs {DIRECTIVES[k]} field(s)")
        if k == "app":
            if not _NAME.match(f[1]):
                raise ProfileError(f"{where}:{n}: app name must match [a-z0-9_-]")
            cur = out.setdefault(f[1], {"app": f[1], "subdir": [], "search": [], "ext": [], "instance": [],
                                        "cna-collection": [], "cpe-target-sw": [], "ref-slug": [],
                                        "text-kind": [], "runtime": "unknown"})
            continue
        if k == "instance":
            continue  # host-side declarations; the collector reads them
        if cur is None:
            raise ProfileError(f"{where}:{n}: '{k}' before 'app'")
        if k in ("marker", "subdir") and not _PATH.match(f[1]):
            raise ProfileError(f"{where}:{n}: {k} must be a relative path inside the site")
        if k == "version":
            if f[1] not in EXTRACTORS or not _PATH.match(f[2]) or not _FIELD.match(f[3]):
                raise ProfileError(f"{where}:{n}: version <{'|'.join(EXTRACTORS)}> <relative file> <field>")
            cur["version"] = f[1:4]
        elif k == "ext":
            if (not _PATH.match(f[2]) or f[3] not in EXTRACTORS or not _PATH.match(f[4]) or not _FIELD.match(f[5])
                    or (len(f) > 6 and f[6] and not _FIELD.match(f[6]))):
                raise ProfileError(f"{where}:{n}: ext <ecosystem> <dir glob> <extractor> <file glob> <field> [title]")
            cur["ext"].append({"ecosystem": f[1], "glob": f[2], "extractor": f[3], "file": f[4], "field": f[5],
                               "title": f[6] if len(f) > 6 else ""})
        elif k == "component":
            if f[1] not in ("cpe", "ecosystem"):
                raise ProfileError(f"{where}:{n}: component cpe <vendor:product> | ecosystem <ecosystem> [name]")
            cur["component"] = f[1:]
        elif k == "runtime":
            if f[1] not in RUNTIMES:
                raise ProfileError(f"{where}:{n}: runtime {'|'.join(RUNTIMES)}")
            cur["runtime"] = f[1]
        elif k in ("ref-slug", "text-kind"):
            try:
                re.compile(f[2])
            except re.error as e:
                raise ProfileError(f"{where}:{n}: {k}: {e}") from None
            cur[k].append((f[1], f[2]))
        elif k in ("cna-collection", "cpe-target-sw"):
            cur[k].append((f[1], f[2]))
        elif k in ("subdir", "search"):
            cur[k].append(f[1])
        else:
            cur[k] = f[1]
    for name, p in out.items():
        if "marker" not in p or "version" not in p or "component" not in p:
            raise ProfileError(f"{where}: app {name} needs marker, version and component")
    return out


@lru_cache(maxsize=1)
def catalog() -> tuple:
    """(profiles by app, the catalog text the collector receives)."""
    profiles: dict = {}
    texts = []
    for fn in sorted(os.listdir(CATALOG)) if os.path.isdir(CATALOG) else []:
        if fn.endswith(".app"):
            with open(os.path.join(CATALOG, fn), encoding="utf-8") as f:
                t = f.read()
            profiles.update(parse(t, fn))
            texts.append(t)
    return profiles, "\n".join(texts)


def profiles() -> dict:
    return catalog()[0]


def collector_preamble() -> str:
    """A shell assignment the collector reads (FV_APPS): the catalog, quoted (profiles never contain quotes)."""
    return "FV_APPS='" + catalog()[1] + "'\n"


def profile_of(comp) -> Optional[dict]:
    """The profile a component came from: an application (detection 'app profile <app>') or one of its
    extensions (extra.app)."""
    keys = comp.keys() if hasattr(comp, "keys") else comp
    det = (comp["detection"] if "detection" in keys else "") or ""
    app = det[len("app profile "):].split(" ", 1)[0] if det.startswith("app profile ") else None
    if app is None and "extra" in keys and comp["extra"]:
        from .db import loads
        extra = comp["extra"] if isinstance(comp["extra"], dict) else loads(comp["extra"], {})
        app = (extra or {}).get("app")
    return profiles().get(app) if app else None


def extension_ecosystems() -> dict:
    """{ecosystem: profile} for every extension ecosystem the catalog defines."""
    return {e["ecosystem"]: p for p in profiles().values() for e in p["ext"]}


# ---------------------------------------------------------------- vulnerability records, keyed for extensions
REKEY_BACKFILL_KEY = "app_rekey_v1"


def _record_ecosystem(p: dict, rows: list, summary: str, refs: list) -> Optional[str]:
    """Which of the profile's extension ecosystems an NVD record is about, if any."""
    for r in rows:
        url = str((r.get("meta") or {}).get("collection_url") or "")
        if r["kind"] == "cna" and url:
            for eco, coll in p["cna-collection"]:
                if coll in url:
                    return eco
    for eco, rx in p["text-kind"]:
        if re.search(rx, summary or "", re.I):
            return eco
    for eco, rx in p["ref-slug"]:
        if any(re.search(rx, u, re.I) for u in refs):
            return eco
    for r in rows:
        tsw = (r.get("meta") or {}).get("target_sw")
        for value, eco in p["cpe-target-sw"]:
            if tsw and tsw == value:
                return eco
    return None


def rekey(rows: list, summary: str, refs: list) -> list:
    """Ecosystem rows for application extensions, derived from one NVD record's CPE and CNA rows by the catalog's
    rules: the extension's slug from a CNA packageName in the profile's collection, else the one slug the record's
    references name, else the CPE product with '_' read as '-'. Ranges are copied. No new source: a re-keying of
    data fleetvuln already holds."""
    out = []
    for p in profiles().values():
        eco = _record_ecosystem(p, rows, summary, refs)
        if eco is None:
            continue
        core = {p["component"][1]} if p["component"][0] == "cpe" else set()
        slugs = set()
        for e, rx in p["ref-slug"]:
            if e == eco:
                for u in refs:
                    slugs |= {m.lower() for m in re.findall(rx, u, re.I)}
        seen = set()

        def named(r) -> bool:  # a CNA row naming its extension by the collection's packageName
            m = r.get("meta") or {}
            return bool(m.get("package_name")) and any(
                c in str(m.get("collection_url") or "") for e, c in p["cna-collection"] if e == eco)
        any_named = any(r["kind"] == "cna" and named(r) for r in rows)
        for r in rows:
            meta = r.get("meta") or {}
            edition = None
            if r["kind"] == "cna":
                if named(r):
                    slug = str(meta["package_name"]).lower()
                elif len(slugs) == 1 and not any_named and not _PAID.search(str(meta.get("product") or "")):
                    # the one slug the references name, for a CNA row that names none; never when the record names
                    # its free extension elsewhere or this row is a paid edition (its own product line and versions)
                    slug = next(iter(slugs))
                else:
                    continue
            elif r["kind"] == "upstream" and r["package"] not in core:
                slug = next(iter(slugs)) if len(slugs) == 1 else r["package"].split(":", 1)[-1].replace("_", "-").lower()
                edition = meta.get("sw_edition")
                if edition:  # a paid edition is its own plugin directory ('duplicator-pro'), not the free slug
                    slug = f"{slug}-{re.sub(r'[^a-z0-9]+', '-', str(edition).lower()).strip('-')}"
            else:
                continue
            ranges, versions = r.get("ranges") or [], r.get("versions") or []
            bound = None
            if not versions and ranges and all(x.get("all_versions") for x in ranges):
                bound = _description_bound(summary)  # an old CPE with no version at all: the text may give one
                if bound:
                    ranges = [bound]
            key = (slug, repr(ranges), repr(versions))
            if key in seen:
                continue
            seen.add(key)
            out.append({"kind": "ecosystem", "ecosystem": eco, "package": slug, "scheme": "generic",
                        "ranges": ranges, "versions": versions, "status": "affected",
                        "meta": {"from": r["kind"], "nvd_package": r["package"], "profile": p["app"],
                                 **({"edition": edition} if edition else {}),
                                 **({"bound_from": "description"} if bound else {})}})
        break
    return out


_PAID = re.compile(r"\b(pro|premium|business|agency|developer|elite|enterprise)\b", re.I)
_BEFORE = re.compile(r"\bbefore (?:version )?v?(\d+(?:\.\d+)+[a-z0-9.-]*)", re.I)
_UP_TO = re.compile(r"\bv?(\d+(?:\.\d+)+[a-z0-9.-]*),? and (?:all )?(?:earlier|prior|below|older)|"
                    r"\b(?:through|up to,? and including,?|up to) (?:version )?v?(\d+(?:\.\d+)+[a-z0-9.-]*)", re.I)


def _description_bound(summary: str) -> Optional[dict]:
    """'... before 2.0.2 ...' / '2.0.1 and earlier' / 'through 2.0.1': the one upper bound an NVD record's text gives
    when its CPE gives none. None when it gives none, or more than one (the text then covers several lines)."""
    before = {m for m in _BEFORE.findall(summary or "")}
    upto = {a or b for a, b in _UP_TO.findall(summary or "")}
    if len(before) + len(upto) != 1:
        return None
    if before:
        return {"introduced": "0", "fixed": before.pop()}
    return {"introduced": "0", "last_affected": upto.pop()}


# bumped when rekey() derives different rows from the same stored records: the backfill runs again once
REKEY_LOGIC = "2"  # 2: paid editions apart, CNA rows of another edition skipped, bounds from the description


def rekey_backfill(db, log=print) -> int:
    """Once per catalog version: derive extension rows for NVD records stored before (or under an older catalog).
    Returns rows added."""
    import hashlib
    from .db import dumps, loads
    mark = hashlib.sha256((REKEY_LOGIC + catalog()[1]).encode()).hexdigest()[:16]
    have = db.one("SELECT value FROM meta WHERE key=?", (REKEY_BACKFILL_KEY,))
    if have and have["value"] == mark:
        return 0
    ecos = sorted(extension_ecosystems())
    added = 0
    with db.tx() as c:
        if ecos:
            c.execute(f"DELETE FROM affected WHERE kind='ecosystem' AND ecosystem IN ({','.join('?' * len(ecos))})"
                      " AND advisory_id LIKE 'nvd:%'", ecos)
        cands = c.execute("SELECT a.id, v.summary, v.refs FROM advisories a JOIN advisory_vulns av ON "
                          "av.advisory_id=a.id JOIN vulns v ON v.id=av.vuln_id WHERE a.source='nvd' AND "
                          "a.withdrawn IS NULL").fetchall() if ecos else []
        for a in cands:
            rows = [dict(r, ranges=loads(r["ranges"], []), versions=loads(r["versions"], []), meta=loads(r["meta"], {}))
                    for r in c.execute("SELECT * FROM affected WHERE advisory_id=? AND kind IN ('upstream', 'cna')",
                                       (a["id"],)).fetchall()]
            for r in rekey(rows, a["summary"] or "", loads(a["refs"], [])):
                c.execute("INSERT INTO affected(advisory_id, kind, ecosystem, package, scheme, ranges, versions,"
                          " status, meta) VALUES(?,?,?,?,?,?,?,?,?)",
                          (a["id"], r["kind"], r["ecosystem"], r["package"], r["scheme"], dumps(r["ranges"]),
                           dumps(r["versions"]), r["status"], dumps(r["meta"])))
                added += 1
        c.execute("INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                  (REKEY_BACKFILL_KEY, mark))
    if added:
        log(f"apps: {added} extension rows derived from stored NVD records")
    return added
