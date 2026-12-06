"""NVD source: the general CVE database, CPE applicability ranges (used for
source builds, firmware and EOL fall-back) and the CNA-supplied CVE 5
``affected`` data (used while NVD analysis lags).

An API key is optional (``FLEETVULN_NVD_API_KEY`` raises the rate limit);
without one, requests are paced to the public limit.  Delta via
``lastModStartDate``.  Offline: ``fleetvuln feeds import nvd <dir>`` reads
saved API pages (JSON) from a mirror.
"""
from __future__ import annotations

import glob
import json
import os
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

from ..db import dumps, loads, now, parse_ts
from .. import apps
from .base import FeedError, Source, shrinks

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE = 2000
SKIP_CNA_VERSION_TYPES = {"git", "rpm", "deb", "dpkg", "apk"}
DISTRO_VENDORS = ("red hat", "redhat", "suse", "canonical", "debian", "ubuntu", "oracle linux", "almalinux", "rocky")


def parse_cpe(cpe: str) -> Optional[dict]:
    p = cpe.split(":")
    if len(p) < 6 or p[0] != "cpe" or p[1] != "2.3":
        return None
    return {"part": p[2], "vendor": p[3], "product": p[4], "version": p[5], "update": p[6] if len(p) > 6 else "*",
            "sw_edition": p[9] if len(p) > 9 else "*", "target_sw": p[10] if len(p) > 10 else "*"}


# a CPE's software edition that is the free product (the one an extension directory carries); any other names a
# separate product line, often with its own version numbering (a 'pro' edition fixed in 4.5 is not the free 1.5)
FREE_EDITIONS = ("*", "-", "", "free", "lite", "community", "basic", "standard", "core")


def _cpe_rows(cve: dict) -> list[dict]:
    rows: dict[str, dict] = {}
    for conf in cve.get("configurations") or []:
        conf_and = (conf.get("operator") == "AND")
        for node in conf.get("nodes") or []:
            negate = node.get("negate", False)
            for m in node.get("cpeMatch") or []:
                if not m.get("vulnerable") or negate:
                    continue
                c = parse_cpe(m.get("criteria", ""))
                if not c:
                    continue
                key = f"{c['vendor']}:{c['product']}"
                ed = c["sw_edition"].lower()
                row = rows.setdefault(key if ed in FREE_EDITIONS else f"{key}#{ed}", {
                    "kind": "upstream", "ecosystem": "cpe", "package": key, "scheme": "generic", "ranges": [],
                    "versions": [], "status": "affected", "meta": {"part": c["part"], "conditional": False}})
                if ed not in FREE_EDITIONS:
                    row["meta"]["sw_edition"] = ed[:40]
                if c["target_sw"] not in ("*", "-", ""):
                    row["meta"]["target_sw"] = c["target_sw"]  # the platform an extension runs on
                if conf_and:
                    row["meta"]["conditional"] = True  # applies only in combination with another platform
                has_range = any(k in m for k in ("versionStartIncluding", "versionStartExcluding",
                                                 "versionEndIncluding", "versionEndExcluding"))
                if has_range:
                    rng = {}
                    if "versionStartIncluding" in m:
                        rng["introduced"] = m["versionStartIncluding"]
                    elif "versionStartExcluding" in m:
                        rng["introduced"] = m["versionStartExcluding"]
                        rng["introduced_exclusive"] = True
                    if "versionEndExcluding" in m:
                        rng["fixed"] = m["versionEndExcluding"]
                    elif "versionEndIncluding" in m:
                        rng["last_affected"] = m["versionEndIncluding"]
                    rng.setdefault("introduced", "0")
                    row["ranges"].append(rng)
                elif c["version"] in ("*", ""):
                    row["ranges"].append({"introduced": "0", "all_versions": True})
                elif c["version"] != "-":
                    v = c["version"].replace("\\", "")
                    if c["update"] not in ("*", "-", ""):
                        v += c["update"]
                    if v not in row["versions"] and len(row["versions"]) < 2000:
                        row["versions"].append(v)
    return list(rows.values())


def _cna_rows(cve: dict) -> list[dict]:
    rows = []
    for blk in cve.get("affected") or []:
        for a in blk.get("affectedData") or []:
            vendor = (a.get("vendor") or "").lower()
            if any(v in vendor for v in DISTRO_VENDORS):
                continue
            prod = (a.get("packageName") or a.get("product") or "").strip().lower()
            if not prod or prod in ("n/a", "unknown"):
                continue
            ranges, versions = [], []
            for v in a.get("versions") or []:
                if (v.get("versionType") or "").lower() in SKIP_CNA_VERSION_TYPES:
                    continue
                if v.get("status") != "affected":
                    continue
                ver = v.get("version")
                if v.get("lessThan") and v["lessThan"] != "*":
                    ranges.append({"introduced": ver if ver not in (None, "", "n/a") else "0", "fixed": v["lessThan"]})
                elif v.get("lessThanOrEqual") and v["lessThanOrEqual"] != "*":
                    ranges.append({"introduced": ver if ver not in (None, "", "n/a") else "0",
                                   "last_affected": v["lessThanOrEqual"]})
                elif ver and ver not in ("n/a", "unspecified", "*"):
                    versions.append(ver)
            if not ranges and not versions:
                continue
            rows.append({"kind": "cna", "ecosystem": "cna", "package": prod, "scheme": "generic", "ranges": ranges,
                         "versions": versions[:500], "status": "affected",
                         "meta": {"vendor": a.get("vendor"), "product": a.get("product"),
                                  "default_status": a.get("defaultStatus"),
                                  **({"package_name": a["packageName"], "collection_url": a.get("collectionURL")}
                                     if a.get("packageName") else {})}})
    return rows


def _metrics(cve: dict) -> dict:
    m = cve.get("metrics") or {}
    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        lst = m.get(key) or []
        if not lst:
            continue
        lst = sorted(lst, key=lambda x: 0 if x.get("type") == "Primary" else 1)
        d = lst[0].get("cvssData") or {}
        if d.get("baseScore") is not None:
            return {"cvss_score": float(d["baseScore"]), "cvss_vector": d.get("vectorString"), "cvss_version": ver}
    return {}


def normalize(cve: dict) -> tuple[str, list[dict], dict]:
    desc = next((d["value"] for d in cve.get("descriptions") or [] if d.get("lang") == "en"), "")
    fields = {"summary": desc[:2000], "published": cve.get("published"),
              "refs": [r["url"] for r in (cve.get("references") or [])[:20] if r.get("url")]}
    fields.update(_metrics(cve))
    rows = _cpe_rows(cve) + _cna_rows(cve)
    rows += apps.rekey(rows, fields["summary"], fields["refs"])  # application extensions (data/apps profiles)
    return cve["id"], rows, fields


class NVDSource(Source):
    name = "nvd"
    default_enabled = True

    def import_cve(self, cve: dict) -> bool:
        vid, rows, fields = normalize(cve)
        status = cve.get("vulnStatus", "")
        withdrawn = cve.get("lastModified") if status == "Rejected" else None
        if withdrawn:
            fields["summary"] = "[REJECTED] " + fields.get("summary", "")
        mod = cve.get("lastModified")
        return self.store.put_advisory("nvd:" + vid, "nvd", mod, [vid], rows, fields, withdrawn=withdrawn)

    def import_page(self, data: dict) -> int:
        changed = 0
        with self.db.tx():
            for v in data.get("vulnerabilities") or []:
                changed += self.import_cve(v["cve"])
        return changed

    def import_dir(self, path: str, log=print) -> dict:
        apps.rekey_backfill(self.db, log)
        files = sorted(glob.glob(os.path.join(path, "*.json"))) if os.path.isdir(path) else [path]
        n = changed = 0
        for f in files:
            with open(f, encoding="utf-8") as fh:
                data = json.load(fh)
            n += len(data.get("vulnerabilities") or [])
            changed += self.import_page(data)
            log(f"nvd: imported {f}")
        return {"records": n, "changed": changed}

    def sync(self, full: bool = False, log=print) -> dict:
        apps.rekey_backfill(self.db, log)  # records stored before (or under an older) application catalog
        st = self.state()
        cursor = None if full else st.get("cursor")
        key = os.environ.get("FLEETVULN_NVD_API_KEY") or self.cfg.get("api_key")
        pause = 0.8 if key else 6.5
        headers = {"apiKey": key} if key else {}
        base = self.cfg.get("api_url", API)
        started = datetime.now(timezone.utc)
        self.save_state(last_run=now(), status="running")
        windows: list[tuple[Optional[str], Optional[str]]] = [(None, None)]
        if cursor:
            start = parse_ts(cursor) - timedelta(minutes=5)
            windows = []
            while start < started:
                end = min(start + timedelta(days=119), started)
                windows.append((start.strftime("%Y-%m-%dT%H:%M:%S.000Z"), end.strftime("%Y-%m-%dT%H:%M:%S.000Z")))
                start = end
        # resume an interrupted sync of the same base (the initial full sync is ~150 rate-limited pages)
        resume = loads((self.db.one("SELECT value FROM meta WHERE key='nvd_resume'") or {"value": "null"})["value"])
        first_wi, first_idx = 0, 0
        if not full and resume and resume.get("cursor") == cursor:
            started = parse_ts(resume["started"])
            windows = [tuple(w) for w in resume["windows"]]
            first_wi, first_idx = resume["wi"], resume["idx"]
            log(f"nvd: resuming at window {first_wi + 1}/{len(windows)}, index {first_idx}")
        total = changed = 0
        try:
            for wi, (ws, we) in enumerate(windows):
                if wi < first_wi:
                    continue
                idx = first_idx if wi == first_wi else 0
                while True:
                    q = {"startIndex": idx, "resultsPerPage": PAGE}
                    if ws:
                        q.update(lastModStartDate=ws, lastModEndDate=we)
                    data = json.loads(self.fetcher.get_bytes(base + "?" + urllib.parse.urlencode(q), headers))
                    if ws is None and idx == 0 and not full:
                        stored = self.db.one("SELECT COUNT(*) AS n FROM advisories WHERE source='nvd'"
                                             " AND withdrawn IS NULL")["n"]
                        if shrinks(int(data.get("totalResults") or 0), stored, minimum=1000):
                            raise FeedError(f"nvd: the API reports {data.get('totalResults')} CVEs, {stored} are stored; "
                                            "refusing a drop of more than half (broken or tampered endpoint?). "
                                            "If it is real: fleetvuln feeds sync --full nvd")
                    got = len(data.get("vulnerabilities") or [])
                    changed += self.import_page(data)
                    total += got
                    idx += got
                    log(f"nvd: {idx}/{data.get('totalResults', '?')} ({ws or 'full'})")
                    done = got == 0 or idx >= data.get("totalResults", 0)
                    self._checkpoint(cursor, started, windows, wi + 1 if done else wi, 0 if done else idx)
                    if done:
                        break
                    time.sleep(pause)
                time.sleep(pause)
        except Exception as e:
            self.save_state(status="error", error=str(e)[:500])
            raise
        stats = {"fetched": total, "changed": changed}
        if self.store.stale:
            stats["stale_skipped"] = self.store.stale  # older than the stored version: no rollback
        self.save_state(cursor=started.strftime("%Y-%m-%dT%H:%M:%SZ"), last_success=now(), status="ok", error=None,
                        stats=stats)
        with self.db.tx() as c:
            c.execute("DELETE FROM meta WHERE key='nvd_resume'")
        return {"fetched": total, "changed": changed}

    def _checkpoint(self, cursor, started, windows, wi: int, idx: int) -> None:
        with self.db.tx() as c:
            c.execute("INSERT INTO meta(key, value) VALUES('nvd_resume', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                      (dumps({"cursor": cursor, "started": started.strftime("%Y-%m-%dT%H:%M:%SZ"),
                              "windows": [list(w) for w in windows], "wi": wi, "idx": idx}),))
