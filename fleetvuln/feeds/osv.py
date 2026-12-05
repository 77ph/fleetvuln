"""OSV source: distribution security trackers (Debian, Ubuntu incl. Pro/ESM,
Alpine, Rocky, AlmaLinux, Red Hat, SUSE, ...) and language ecosystems, from
the free OSV bulk export.  No API key.  Delta via ``modified_id.csv``.

Only GET requests for public data are made; inventory never leaves the host
(R-NFR-4).  For air-gapped segments point ``base_url`` at a local mirror
(``file:///srv/mirror/osv``) or import zips with ``fleetvuln feeds import``.
"""
from __future__ import annotations

import io
import json
import os
import re
import urllib.parse
import zipfile
from typing import Iterable, Optional

from ..db import Database, dumps, now
from .base import FeedError, Source, is_distro_ecosystem, scheme_for_ecosystem, shrinks

DEFAULT_BASE = "https://osv-vulnerabilities.storage.googleapis.com"
FULL_RESYNC_THRESHOLD = 4000
_ECOSYSTEM = re.compile(r"[A-Za-z][A-Za-z0-9 .+_-]{0,40}")  # OSV names: Debian, crates.io, Rocky Linux, ...
MAX_RECORD_BYTES = 32 << 20


def vuln_ids_of(rec: dict) -> list[str]:
    ids = [rec["id"]] + list(rec.get("aliases") or []) + list(rec.get("upstream") or [])
    cves = sorted({i for i in ids if i.startswith("CVE-")})
    return cves or [rec["id"]]


def _intervals(events: list[dict]) -> list[dict]:
    out: list[dict] = []
    cur: Optional[dict] = None
    for ev in events:
        if "introduced" in ev:
            if cur is not None:
                out.append(cur)
            cur = {"introduced": ev["introduced"]}
        elif "fixed" in ev or "last_affected" in ev or "limit" in ev:
            if cur is None:
                cur = {"introduced": "0"}
            if "fixed" in ev:
                cur["fixed"] = ev["fixed"]
            elif "last_affected" in ev:
                cur["last_affected"] = ev["last_affected"]
            else:
                cur["limit"] = ev["limit"]
            out.append(cur)
            cur = None
    if cur is not None:
        out.append(cur)
    return out


def normalize(rec: dict) -> tuple[list[str], list[dict], dict]:
    """OSV record -> (vuln ids, affected rows, vuln fields)."""
    rows: list[dict] = []
    prio: dict[str, str] = {}
    for a in rec.get("affected") or []:
        pkg = a.get("package") or {}
        eco, name = pkg.get("ecosystem"), pkg.get("name")
        if not eco or not name:
            continue
        ranges: list[dict] = []
        for r in a.get("ranges") or []:
            if r.get("type") in ("ECOSYSTEM", "SEMVER"):
                ranges.extend(_intervals(r.get("events") or []))
        es = a.get("ecosystem_specific") or {}
        meta = {}
        if es.get("urgency"):
            meta["urgency"] = es["urgency"]
            prio[eco.split(":")[0]] = es["urgency"]
        if es.get("availability"):
            meta["availability"] = es["availability"]
        if es.get("binaries"):
            meta["binaries"] = [b.get("binary_name") if isinstance(b, dict) else b for b in es["binaries"]][:50]
        fixed = any("fixed" in r for r in ranges)
        rows.append({"kind": "distro" if is_distro_ecosystem(eco) else "ecosystem", "ecosystem": eco,
                     "package": name, "scheme": scheme_for_ecosystem(eco), "ranges": ranges,
                     "versions": (a.get("versions") or [])[:500], "status": "fixed" if fixed else "unfixed",
                     "meta": meta})
    fields: dict = {"summary": rec.get("summary") or (rec.get("details") or "")[:1000],
                    "published": rec.get("published"),
                    "refs": [r["url"] for r in (rec.get("references") or [])[:20] if r.get("url")]}
    for s in rec.get("severity") or []:
        t = s.get("type", "")
        if t.startswith("CVSS_V3") and "cvss_vector" not in fields:
            fields["cvss_vector"] = s.get("score")
            fields["cvss_version"] = "3.x"
        elif t == "Ubuntu":
            prio["Ubuntu"] = s.get("score")
    if prio:
        fields["distro_priority"] = prio
    return vuln_ids_of(rec), rows, fields


class OSVSource(Source):
    name = "osv"
    default_enabled = True

    @property
    def base(self) -> str:
        return self.cfg.get("base_url", DEFAULT_BASE).rstrip("/")

    def ecosystems(self) -> list[str]:
        conf = self.cfg.get("ecosystems", ["auto"])
        out: list[str] = []
        for e in conf:
            if e == "auto":
                out.extend(self.auto_ecosystems())
            else:
                out.append(e)
        return sorted(set(out))

    def auto_ecosystems(self) -> list[str]:
        """Top-level OSV ecosystems needed by the current inventory."""
        out = set()
        for r in self.db.q("SELECT distro_ecosystems FROM hosts"):
            d = json.loads(r["distro_ecosystems"] or "{}")
            for p in d.get("patterns", []):
                out.add(p.split(":", 1)[0])
        for r in self.db.q("SELECT DISTINCT ecosystem FROM components WHERE class='ecosystem' AND ecosystem IS NOT NULL"):
            if _ECOSYSTEM.fullmatch(r["ecosystem"]):  # inventory is untrusted: no path tricks in feed URLs
                out.add(r["ecosystem"])
        return sorted(out)

    def url(self, eco: str, leaf: str) -> str:
        if not _ECOSYSTEM.fullmatch(eco):
            raise FeedError(f"refusing OSV ecosystem name {eco[:60]!r}")
        return f"{self.base}/{urllib.parse.quote(eco, safe='')}/{leaf}"

    def fleet_patterns(self) -> list[str]:
        """Distro ecosystem patterns used by the fleet (rows for other releases are not stored in full)."""
        out = set()
        for r in self.db.q("SELECT distro_ecosystems FROM hosts"):
            out.update((json.loads(r["distro_ecosystems"] or "{}") or {}).get("patterns", []))
        return sorted(out)

    def _keeper(self):
        if self.cfg.get("store_all_releases"):
            return None
        pats = self.fleet_patterns()
        if not pats:
            return None  # no inventory yet: keep everything
        import fnmatch
        cache: dict = {}

        def keep(row) -> bool:
            e = row["ecosystem"]
            if e not in cache:
                cache[e] = any(fnmatch.fnmatchcase(e, p) for p in pats)
            return cache[e]
        return keep

    def import_record(self, rec: dict, keep=None) -> bool:
        ids, rows, fields = normalize(rec)
        if keep is None and not hasattr(self, "_keep"):
            self._keep = self._keeper()
        return self.store.put_advisory("osv:" + rec["id"], "osv", rec.get("modified"), ids, rows, fields,
                                       withdrawn=rec.get("withdrawn"), keep=keep or getattr(self, "_keep", None),
                                       digest_payload=[ids, rows, fields, rec.get("withdrawn"), self.fleet_digest()])

    def fleet_digest(self) -> str:
        if not hasattr(self, "_fdigest"):
            self._fdigest = "all" if self.cfg.get("store_all_releases") else ",".join(self.fleet_patterns())
        return self._fdigest

    def import_zip(self, path_or_bytes, log=print) -> dict:
        with zipfile.ZipFile(path_or_bytes if isinstance(path_or_bytes, str) else io.BytesIO(path_or_bytes)) as zf:
            return self._import_zipfile(zf, log)

    def _import_zipfile(self, zf: zipfile.ZipFile, log) -> dict:
        n = changed = errors = 0
        newest: dict = {}
        names = [x for x in zf.namelist() if x.endswith(".json")]
        batch = 2000
        for i in range(0, len(names), batch):
            with self.db.tx():
                for nm in names[i:i + batch]:
                    try:
                        if zf.getinfo(nm).file_size > MAX_RECORD_BYTES:
                            raise ValueError("record too large")
                        rec = json.loads(zf.read(nm))
                        changed += self.import_record(rec)
                        for a in rec.get("affected") or []:
                            fam = ((a.get("package") or {}).get("ecosystem") or "").split(":", 1)[0]
                            if fam and (rec.get("modified") or "") > newest.get(fam, ""):
                                newest[fam] = rec["modified"]
                    except (ValueError, KeyError) as e:
                        errors += 1
                        if errors < 5:
                            log(f"osv: skip {nm}: {e}")
                    n += 1
            log(f"osv: {min(i + batch, len(names))}/{len(names)} records")
        self.mark_families_synced()
        for fam, ts in newest.items():  # offline import: later online syncs continue as deltas from here
            if not self.state(f"osv:{fam}").get("cursor"):
                self.save_state(f"osv:{fam}", cursor=ts, stats={"patterns": [p for p in self.fleet_patterns()
                                                                             if p.split(":", 1)[0] == fam]})
        return {"records": n, "changed": changed, "errors": errors}

    def mark_families_synced(self) -> None:
        """Record which distro families now have data (also for offline imports)."""
        for r in self.db.q("SELECT DISTINCT substr(ecosystem, 1, instr(ecosystem || ':', ':') - 1) AS fam"
                           " FROM distro_presence"):
            st = self.state(f"osv:{r['fam']}")
            if not st.get("last_success"):
                self.save_state(f"osv:{r['fam']}", last_success=now(), status="ok")

    def sync(self, full: bool = False, log=print) -> dict:
        stats: dict = {}
        ecos = self.ecosystems()
        if not ecos:
            log("osv: no ecosystems configured or derivable from inventory yet; submit inventory first")
        for eco in ecos:
            key = f"osv:{eco}"
            st = self.state(key)
            try:
                self.save_state(key, last_run=now(), status="running")
                pats = [p for p in self.fleet_patterns() if p.split(":", 1)[0] == eco]
                prev = (json.loads(st.get("stats") or "{}") or {}).get("patterns", [])
                cursor = st.get("cursor") if not full else None
                if cursor and not self.cfg.get("store_all_releases") and set(pats) - set(prev):
                    log(f"osv: {eco}: fleet now has {sorted(set(pats) - set(prev))}: full re-import")
                    cursor = None
                prev_full = (json.loads(st.get("stats") or "{}") or {}).get("full_records")
                res = self._sync_eco(eco, cursor, log, prev_full=prev_full, force=full)
                res.setdefault("full_records", prev_full)
                res["patterns"] = pats
                if self.store.stale:
                    log(f"osv: {eco}: {self.store.stale} records older than the stored version skipped (no rollback)")
                    res["stale_skipped"], self.store.stale = self.store.stale, 0
                self.save_state(key, cursor=res.pop("cursor"), last_success=now(), status="ok", error=None, stats=res)
                stats[eco] = res
            except Exception as e:  # degrade per ecosystem, never fail the cycle
                self.save_state(key, status="error", error=str(e)[:500])
                stats[eco] = {"error": str(e)[:200]}
                log(f"osv: {eco}: {e}")
        return stats

    def _sync_eco(self, eco: str, cursor: Optional[str], log, prev_full: Optional[int] = None,
                  force: bool = False) -> dict:
        csv = self.fetcher.get_bytes(self.url(eco, "modified_id.csv")).decode("utf-8", "replace")
        lines = [ln.split(",", 1) for ln in csv.splitlines() if "," in ln]
        newest = lines[0][0] if lines else (cursor or now())
        if cursor:
            todo = []
            for ts, vid in lines:
                if ts <= cursor:
                    break
                todo.append((ts, vid))
            if len(todo) <= FULL_RESYNC_THRESHOLD:
                changed = 0
                failed_ts = []
                for ts, vid in todo:
                    try:
                        rec = json.loads(self.fetcher.get_bytes(self.url(eco, urllib.parse.quote(vid) + ".json")))
                    except FeedError as e:
                        log(f"osv: {eco}/{vid}: {e}")
                        failed_ts.append(ts)
                        continue
                    changed += self.import_record(rec)
                new_cursor = newest
                if failed_ts:
                    # never move the cursor past a record we could not fetch: it is retried next time
                    oldest_failed = min(failed_ts)
                    new_cursor = max([t for t, _ in lines if t < oldest_failed and t >= cursor] or [cursor])
                log(f"osv: {eco}: {len(todo)} modified since {cursor}, {changed} changed, {len(failed_ts)} failed")
                return {"mode": "delta", "fetched": len(todo), "changed": changed, "failed": len(failed_ts),
                        "cursor": new_cursor}
            log(f"osv: {eco}: {len(todo)} modified records; full re-import is cheaper")
        dest = os.path.join(self.workdir, f"osv-{eco.replace(' ', '_').replace('/', '_')}.zip")
        log(f"osv: {eco}: downloading full export")
        self.fetcher.download(self.url(eco, "all.zip"), dest)
        with zipfile.ZipFile(dest) as zf:
            count = sum(1 for x in zf.namelist() if x.endswith(".json"))
        if not force and shrinks(count, prev_full):
            os.remove(dest)
            raise FeedError(f"{eco}: the export has {count} records, the last one {prev_full}; refusing a drop of more "
                            f"than half (truncated or tampered export?). If it is real: fleetvuln feeds sync --full osv")
        res = self.import_zip(dest, log)
        res["full_records"] = count
        try:
            os.remove(dest)
        except OSError:
            pass
        res.update(mode="full", cursor=newest)
        return res
