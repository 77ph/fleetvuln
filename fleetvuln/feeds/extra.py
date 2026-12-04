"""Smaller sources: CISA KEV (known exploited), EPSS (exploit prediction,
optional), and local OSV-format advisories (vendor / appliance / in-house
advisories written by the operator or the AI agent)."""
from __future__ import annotations

import csv
import glob
import io
import json
import os

from ..db import now
from .base import Source
from .osv import OSVSource

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


class KEVSource(Source):
    name = "kev"
    default_enabled = True

    def import_data(self, data: dict) -> dict:
        entries = {v["cveID"]: v for v in data.get("vulnerabilities") or [] if v.get("cveID")}
        changed = self.store.set_kev(entries)
        return {"entries": len(entries), "changed": changed}

    def sync(self, full: bool = False, log=print) -> dict:
        self.save_state(last_run=now(), status="running")
        try:
            data = json.loads(self.fetcher.get_bytes(self.cfg.get("url", KEV_URL)))
            res = self.import_data(data)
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
            rows = [ln for ln in raw.splitlines() if not ln.startswith("#")]
            n = 0
            with self.db.tx() as c:
                for r in csv.DictReader(io.StringIO("\n".join(rows))):
                    cur = c.execute("UPDATE vulns SET epss=? WHERE id=?", (float(r["epss"]), r["cve"]))
                    n += cur.rowcount
        except Exception as e:
            self.save_state(status="error", error=str(e)[:500])
            raise
        self.save_state(last_success=now(), status="ok", error=None, stats={"updated": n})
        return {"updated": n}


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
