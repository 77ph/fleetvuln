"""Services that answer anyone who connects unless authentication is turned on (data/exposures.json): Redis,
memcached, MongoDB, Elasticsearch, the Docker API. No CVE describes such a service; the way in is the setting. The
collector reports, per running instance, whether authentication is on, off or unknown (record A); each is a component
of class 'exposure', matched against a built-in advisory FV-EXPOSURE-* that is scored by its vector like any other,
so its reachability, priority and lifecycle are the usual ones. Turning authentication on remediates the finding."""
from __future__ import annotations

import re
from functools import lru_cache
from typing import Optional

SOURCE = "fleetvuln"
STATES = ("off", "unknown", "on")   # worst first
_WORD = re.compile(r"^[a-z0-9-]{1,40}$")


@lru_cache(maxsize=1)
def catalog() -> dict:
    from .inventory import _load
    return _load("exposures.json")


def services() -> dict:
    return catalog()["services"]


def why_text(words: list) -> str:
    known = catalog().get("why") or {}
    return "; ".join(known.get(w, w) for w in words)


def component(f: list) -> Optional[dict]:
    """The component for one 'A <service> <state> <executable|-> <why>' record; None for a service not in the
    catalog or a state it does not know."""
    service = f[1] if len(f) > 1 else ""
    state = f[2] if len(f) > 2 else ""
    if service not in services() or state not in STATES:
        return None
    exe = f[3] if len(f) > 3 and f[3] not in ("", "-") else ""
    words = [w for w in (f[4] if len(f) > 4 else "").split() if _WORD.match(w)][:8]
    return {"class": "exposure", "name": service, "version": state, "path": exe[:1024],
            "detection": "authentication check", "extra": {"auth": state, "why": words}}


def merge(comps: list) -> list:
    """One component per service and program: two instances of one program (two Redis ports) are one component in
    the worst state either is in."""
    out: dict = {}
    for c in comps:
        k = (c["name"], c["path"])
        if k not in out or STATES.index(c["version"]) < STATES.index(out[k]["version"]):
            out[k] = c
    return list(out.values())


def sync_catalog(db) -> int:
    """Store the catalog as advisories (source 'fleetvuln'); a service taken out of it is withdrawn. Returns how many
    changed. Unchanged entries are skipped by their digest, so a correlation run normally changes nothing."""
    from .feeds.base import Store
    store = Store(db)
    changed, ids = 0, set()
    for name, s in sorted(services().items()):
        adv = f"{SOURCE}:{s['id']}"
        ids.add(adv)
        row = {"kind": "exposure", "ecosystem": SOURCE, "package": name, "scheme": "none", "ranges": [],
               "versions": [], "meta": {"fix": s.get("fix", "")}}
        fields = {"summary": s["summary"], "cvss_vector": s["vector"], "cvss_version": "3.1",
                  "published": "2026-12-11T00:00:00Z"}
        changed += store.put_advisory(adv, SOURCE, None, [s["id"]], [row], fields)
    for r in db.q("SELECT id FROM advisories WHERE source=? AND withdrawn IS NULL", (SOURCE,)):
        if r["id"] not in ids:
            changed += store.put_advisory(r["id"], SOURCE, None, [], [], {}, withdrawn="2026-12-11T00:00:00Z")
    return changed
