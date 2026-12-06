"""WordPress core, plugins and themes, keyed the way the collector reports them (owner, 2026-12-06).

The collector reports a site's core as ecosystem 'WordPress' (package 'wordpress'), and each plugin and theme as
'WordPress:Plugin' / 'WordPress:Theme' with the wordpress.org slug (its directory name). OSV has no WordPress
data. NVD does, in two shapes:
  * CPE configurations: 'cpe:2.3:a:<vendor>:<product>:*:...:wordpress:*:*' (target_sw 'wordpress'). The vendor
    and product are NVD's own names, not the slug: 'litespeedtech:litespeed_cache' for 'litespeed-cache';
  * CNA records: Patchstack gives the slug ('packageName', with a collectionURL naming the wordpress.org plugin directory);
    Wordfence gives the display name only, but references the plugin's trac or wordpress.org page, which carries
    the slug.
This module turns an NVD record's rows into WordPress ecosystem rows: the slug from the CNA packageName, else from
the record's wordpress.org references, else NVD's product name with '_' read as '-'. Ranges are copied from the
CPE or CNA row. Nothing here is a new source: it re-keys what the NVD feed already holds.
"""
from __future__ import annotations

import re
from typing import Optional

from ..db import Database, dumps, loads

CORE = "WordPress"
PLUGIN = "WordPress:Plugin"
THEME = "WordPress:Theme"
BACKFILL_KEY = "wordpress_rows_v1"

_REF_SLUG = re.compile(r"https?://(?:(plugins|themes)\.trac\.wordpress\.org/(?:browser|changeset/\d+|log)/|"
                       r"(?:[a-z]{2}\.)?wordpress\.org/(plugins|themes)/|downloads\.wordpress\.org/(plugin|theme)/)"
                       r"([a-z0-9][a-z0-9-]{0,99})", re.I)
# "The X plugin for WordPress", "The X plugin before 2.3.1 for WordPress", "a WordPress plugin"
_TEXT_KIND = re.compile(r"\b(plugin|theme)\b[^.]{0,120}?\bfor\s+WordPress\b|\bWordPress\s+(plugin|theme)\b", re.I)


def _kind_of(summary: str, refs: list, target_sw: Optional[str]) -> Optional[str]:
    m = _TEXT_KIND.search(summary or "")
    if m:
        return THEME if (m.group(1) or m.group(2)).lower() == "theme" else PLUGIN
    for r in refs:
        m = _REF_SLUG.search(r)
        if m:
            k = (m.group(1) or m.group(2) or m.group(3)).lower()
            return THEME if k.startswith("theme") else PLUGIN
    return PLUGIN if (target_sw or "").lower() == "wordpress" else None


def _ref_slugs(refs: list, kind: str) -> set:
    want = "theme" if kind == THEME else "plugin"
    out = set()
    for r in refs:
        for m in _REF_SLUG.finditer(r):
            if (m.group(1) or m.group(2) or m.group(3)).lower().startswith(want):
                out.add(m.group(4).lower())
    return out


def derive(rows: list, summary: str, refs: list) -> list:
    """WordPress ecosystem rows for one NVD record's affected rows (upstream CPE and CNA rows)."""
    out = []
    core = [r for r in rows if r["kind"] == "upstream" and r["package"] == "wordpress:wordpress"
            and not (r.get("meta") or {}).get("conditional")]
    target = next(((r.get("meta") or {}).get("target_sw") for r in rows
                   if (r.get("meta") or {}).get("target_sw") == "wordpress"), None)
    kind = None
    for r in rows:  # a CNA record naming the wordpress.org collection says it outright
        url = str((r.get("meta") or {}).get("collection_url") or "")
        if r["kind"] == "cna" and "wordpress.org/" in url:
            kind = THEME if "/themes" in url else PLUGIN
            break
    kind = kind or _kind_of(summary, refs, target)
    if kind is None:
        # WordPress core itself: only when the record is not about an extension running on it
        for r in core:
            out.append(dict(r, kind="ecosystem", ecosystem=CORE, package="wordpress"))
        return out
    slugs = _ref_slugs(refs, kind)
    seen = set()
    for r in rows:
        meta = r.get("meta") or {}
        if r["kind"] == "cna":
            url = str(meta.get("collection_url") or "")
            if meta.get("package_name") and "wordpress.org/" in url:
                slug = str(meta["package_name"]).lower()
            elif len(slugs) == 1:
                slug = next(iter(slugs))
            else:
                continue
        elif r["kind"] == "upstream" and r["package"] != "wordpress:wordpress":
            product = r["package"].split(":", 1)[-1]
            slug = next(iter(slugs)) if len(slugs) == 1 else product.replace("_", "-").lower()
        else:
            continue
        key = (slug, dumps(r.get("ranges") or []), dumps(r.get("versions") or []))
        if key in seen:
            continue
        seen.add(key)
        out.append({"kind": "ecosystem", "ecosystem": kind, "package": slug, "scheme": "generic",
                    "ranges": r.get("ranges") or [], "versions": r.get("versions") or [], "status": "affected",
                    "meta": {"from": r["kind"], "nvd_package": r["package"]}})
    return out


def backfill(db: Database, log=print) -> int:
    """Once: derive WordPress rows for NVD records stored before this module existed. Returns rows added."""
    if db.one("SELECT 1 FROM meta WHERE key=?", (BACKFILL_KEY,)):
        return 0
    added = 0
    cands = db.q("SELECT a.id, v.summary, v.refs FROM advisories a JOIN advisory_vulns av ON av.advisory_id=a.id"
                 " JOIN vulns v ON v.id=av.vuln_id WHERE a.source='nvd' AND a.withdrawn IS NULL"
                 " AND (v.summary LIKE '%WordPress%' OR v.refs LIKE '%wordpress.org%')")
    with db.tx() as c:
        for a in cands:
            if c.execute("SELECT 1 FROM affected WHERE advisory_id=? AND ecosystem LIKE 'WordPress%' LIMIT 1",
                         (a["id"],)).fetchone():
                continue
            rows = [dict(r, ranges=loads(r["ranges"], []), versions=loads(r["versions"], []),
                         meta=loads(r["meta"], {}))
                    for r in c.execute("SELECT * FROM affected WHERE advisory_id=?", (a["id"],)).fetchall()]
            for r in derive(rows, a["summary"] or "", loads(a["refs"], [])):
                c.execute("INSERT INTO affected(advisory_id, kind, ecosystem, package, scheme, ranges, versions,"
                          " status, meta) VALUES(?,?,?,?,?,?,?,?,?)",
                          (a["id"], r["kind"], r["ecosystem"], r["package"], r["scheme"], dumps(r["ranges"]),
                           dumps(r["versions"]), r["status"], dumps(r["meta"])))
                added += 1
        c.execute("INSERT INTO meta(key, value) VALUES(?, ?)", (BACKFILL_KEY, str(added)))
    if added:
        log(f"wordpress: derived {added} rows from stored NVD records")
    return added
