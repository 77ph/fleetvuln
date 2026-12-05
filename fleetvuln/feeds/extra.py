"""Smaller sources: CISA KEV (known exploited), EPSS (exploit prediction,
optional), and local OSV-format advisories (vendor / appliance / in-house
advisories written by the operator or the AI agent)."""
from __future__ import annotations

import csv
import glob
import io
import json
import os
import re

from ..db import now
from .base import FeedError, Source, shrinks
from .osv import OSVSource

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


class KEVSource(Source):
    name = "kev"
    default_enabled = True
    # plausibility: CISA almost never removes entries; a catalog that drops more than this many (or 5 %) of the
    # current ones is a truncated or tampered file, and applying it would silently demote known-exploited findings
    MAX_REMOVED = 10

    def import_data(self, data: dict, force: bool = False) -> dict:
        vulns = data.get("vulnerabilities") or []
        entries = {v["cveID"]: v for v in vulns if isinstance(v, dict) and v.get("cveID")}
        if not entries:
            raise FeedError("kev: the catalog has no entries")
        if isinstance(data.get("count"), int) and data["count"] != len(vulns):
            raise FeedError(f"kev: the catalog says count={data['count']} but lists {len(vulns)} entries")
        current = {r["id"] for r in self.db.q("SELECT id FROM vulns WHERE kev=1")}
        removed = current - set(entries)
        if not force and len(removed) > max(self.MAX_REMOVED, len(current) // 20):
            raise FeedError(f"kev: the catalog would remove {len(removed)} of {len(current)} known-exploited entries; "
                            "refusing (truncated or tampered file?). If it is real: fleetvuln feeds sync --full kev")
        changed = self.store.set_kev(entries)
        return {"entries": len(entries), "changed": changed, "removed": len(removed)}

    def sync(self, full: bool = False, log=print) -> dict:
        self.save_state(last_run=now(), status="running")
        try:
            data = json.loads(self.fetcher.get_bytes(self.cfg.get("url", KEV_URL)))
            if not isinstance(data, dict):
                raise FeedError("kev: not a catalog")
            prev = self.state().get("cursor") or ""
            rel = str(data.get("dateReleased") or "")
            if not full and prev and rel and rel[:19] < prev[:19]:
                raise FeedError(f"kev: catalog released {rel[:19]} is older than the one applied ({prev[:19]}); "
                                "refusing a replayed or stale copy. If it is intended: fleetvuln feeds sync --full kev")
            res = self.import_data(data, force=full)
        except Exception as e:
            self.save_state(status="error", error=str(e)[:500])
            raise
        self.save_state(cursor=data.get("dateReleased") or now(), last_success=now(), status="ok", error=None, stats=res)
        log(f"kev: {res}")
        return res


class EPSSSource(Source):
    """EPSS scores only enrich prioritisation; they do not bump change cursors
    (daily churn on every CVE would drown real deltas)."""
    name = "epss"
    default_enabled = False

    def sync(self, full: bool = False, log=print) -> dict:
        self.save_state(last_run=now(), status="running")
        try:
            raw = self.fetcher.get_bytes(self.cfg.get("url", EPSS_URL)).decode("utf-8", "replace")
            res = self.import_text(raw, force=full)
        except Exception as e:
            self.save_state(status="error", error=str(e)[:500])
            raise
        self.save_state(cursor=res.get("score_date") or None, last_success=now(), status="ok", error=None, stats=res)
        return res

    def import_text(self, raw: str, force: bool = False) -> dict:
        """Validate the whole file, then apply it.  Refused (unless ``force``): a file dated before the one applied
        (replay), or one with less than half of the previous rows (truncated or tampered)."""
        lines = raw.splitlines()
        m = re.search(r"score_date:(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})", lines[0] if lines else "")
        score_date = m.group(1).replace(" ", "T") if m else ""
        st = self.state()
        prev_date = st.get("cursor") or ""
        prev_rows = (json.loads(st.get("stats") or "{}") or {}).get("rows")
        if not force and prev_date and score_date and score_date[:19] < prev_date[:19]:
            raise FeedError(f"epss: scores dated {score_date} are older than the ones applied ({prev_date[:19]}); "
                            "refusing a replayed or stale copy")
        scores, invalid = [], 0
        for r in csv.DictReader(io.StringIO("\n".join(ln for ln in lines if not ln.startswith("#")))):
            try:
                v = float(r.get("epss") or "")
            except ValueError:
                invalid += 1
                continue
            cve = r.get("cve") or ""
            if not (0.0 <= v <= 1.0) or not cve.startswith("CVE-"):
                invalid += 1
                continue
            scores.append((v, cve))
        if not force and shrinks(len(scores), prev_rows, minimum=10000):
            raise FeedError(f"epss: {len(scores)} scores, the last file had {prev_rows}; refusing a drop of more than "
                            "half (truncated or tampered file?). If it is real: fleetvuln feeds sync --full epss")
        n = 0
        with self.db.tx() as c:
            for v, cve in scores:
                n += c.execute("UPDATE vulns SET epss=? WHERE id=?", (v, cve)).rowcount
        return {"updated": n, "rows": len(scores), "invalid": invalid, "score_date": score_date}


class LocalSource(Source):
    """OSV-format JSON files from local directories.

    Use it for vendor/appliance advisories, embargoed in-house findings, or
    data for systems no public feed covers.  The ``ecosystem`` may be a distro
    ecosystem, a language ecosystem, or ``cpe`` with ``package.name`` set to
    ``vendor:product`` (matched by the upstream strategy against source builds
    and firmware).
    """
    name = "local"
    default_enabled = True

    def sync(self, full: bool = False, log=print) -> dict:
        paths = self.cfg.get("paths", [])
        osv = OSVSource(self.db, {}, self.fetcher, self.workdir)
        n = changed = 0
        errors = []
        for p in paths:
            files = sorted(glob.glob(os.path.join(p, "**", "*.json"), recursive=True)) if os.path.isdir(p) else [p]
            for f in files:
                try:
                    with open(f, encoding="utf-8") as fh:
                        rec = json.load(fh)
                    from .osv import normalize
                    ids, rows, fields = normalize(rec)
                    for r in rows:
                        if r["ecosystem"] == "cpe":
                            r["kind"], r["scheme"] = "upstream", "generic"
                    changed += self.store.put_advisory("local:" + rec["id"], "local", rec.get("modified"), ids, rows,
                                                       fields, withdrawn=rec.get("withdrawn"))
                    n += 1
                except (OSError, ValueError, KeyError) as e:
                    errors.append(f"{f}: {e}")
        self.save_state(last_run=now(), last_success=now(), status="ok" if not errors else "partial",
                        error="; ".join(errors)[:500] or None, stats={"records": n, "changed": changed})
        return {"records": n, "changed": changed, "errors": errors}
