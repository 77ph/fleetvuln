"""Attack paths: findings combined into what an attacker can do with them on one host.

A public write-up that says "from a visitor of your web server to root" adds nothing to the advisory feeds but
this combination: a remote, unauthenticated flaw in a network service (the entry) and a local privilege escalation
(the kernel, a setuid helper) on the same host. Each one alone may rate high or medium; together they are remote
code execution to root. This module finds such pairs in the open findings so that the briefing leads with them.

Classification is by the CVSS vector stored with the vulnerability and by component (data/attack_paths.json).
Unscored kernel CVEs, common in their first days, count as escalations when their description names a
memory-safety flaw. Everything listed carries finding ids and remediation units to act on.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Optional

from .cvss import sev_rank
from .db import Database, loads, parse_ts
from .inventory import _load as _load_data, upstream_identity

DATA = _load_data("attack_paths.json")
_UNSCORED_KERNEL = re.compile("|".join(DATA["unscored_kernel_escalation"]), re.I)
ACTIVE_STATES = ("new", "triaged", "action-decided", "deferred", "accepted-risk")  # not mitigated, not closed
LISTED = 5       # entries / escalations listed per path (the rest: counts and finding ids)
FRESH_DAYS = 14  # an entry published this recently makes the path 'fresh'


def vector(v: Optional[str]) -> dict:
    """'CVSS:3.1/AV:N/AC:L/...' (or a bare CVSS 2 vector) -> {'AV': 'N', ...}."""
    out = {}
    for part in (v or "").split("/"):
        k, _, val = part.partition(":")
        if k and val and k != "CVSS":
            out[k] = val
    return out


def is_entry_vector(m: dict) -> bool:
    """Network, no privileges, no user interaction, and a high confidentiality or integrity impact."""
    if not m or m.get("AV") != "N":
        return False
    if "Au" in m:  # CVSS 2
        return m.get("Au") == "N" and "C" in (m.get("C"), m.get("I"))
    high = "H" in (m.get("C"), m.get("I"), m.get("VC"), m.get("VI"))
    return m.get("PR") == "N" and m.get("UI") == "N" and high


def is_escalation_vector(m: dict) -> bool:
    """Local, at most low privileges, no user interaction, high confidentiality and integrity impact."""
    if not m or m.get("AV") != "L":
        return False
    if "Au" in m:
        return m.get("C") == "C" and m.get("I") == "C"
    ci = (m.get("C"), m.get("I")) if "C" in m else (m.get("VC"), m.get("VI"))
    return m.get("PR") in ("N", "L") and m.get("UI") == "N" and ci == ("H", "H")


def _matches(names: set, wanted: list) -> bool:
    for w in wanted:
        w = w.lower()
        if w.endswith("*"):
            if any(n.startswith(w[:-1]) for n in names):
                return True
        elif w in names:
            return True
    return False


def _names(row) -> set:
    out = set()
    for n in (row["comp_name"], row["source_name"]):
        if n:
            out.add(n.lower())
            out.add(upstream_identity(n)["upstream"].lower())
    return out


def classify(row) -> Optional[tuple]:
    """('entry'|'escalation', basis) for one finding row, or None."""
    m = vector(row["cvss_vector"])
    names = _names(row)
    if is_entry_vector(m) and _matches(names, DATA["network_services"]):
        return "entry", "cvss"
    kernel = row["comp_class"] == "kernel"
    if kernel or _matches(names, DATA["privilege_boundaries"]):
        if is_escalation_vector(m):
            return "escalation", "cvss"
        if kernel and not m and _UNSCORED_KERNEL.search(row["summary"] or ""):
            return "escalation", "description (no CVSS yet)"
    return None


def _item(row, basis: str) -> dict:
    return {"finding_id": row["id"], "vuln": row["vuln_id"], "component": row["comp_name"],
            "verdict": row["verdict"], "state": row["state"], "severity": row["severity"],
            "cvss": row["cvss_score"], "vector": row["cvss_vector"], "kev": bool(row["kev"]),
            "published": row["published"], "basis": basis}


def _ordered(items: list) -> list:
    """KEV first, then affected before possibly-affected, then severity, then the newest."""
    items = sorted(items, key=lambda i: i["published"] or "", reverse=True)
    return sorted(items, key=lambda i: (not i["kev"], i["verdict"] != "affected", -sev_rank(i["severity"] or "unknown")))


def _age_days(ts: Optional[str], now: datetime) -> float:
    dt = parse_ts(ts) if ts else None
    return (now - dt).total_seconds() / 86400 if dt else float("inf")


def find(db: Database, now: Optional[datetime] = None) -> list[dict]:
    """Attack paths per host, most urgent first."""
    from .briefing import _unit_key, unit_id
    now = now or datetime.now(timezone.utc)
    ph = ",".join("?" * len(ACTIVE_STATES))
    rows = db.q(
        "SELECT f.id, f.host_id, f.vuln_id, f.verdict, f.state, f.severity, f.remediation, f.component_key,"
        " c.name AS comp_name, c.source_name, c.class AS comp_class,"
        " json_extract(f.explanation, '$.component') AS comp, json_extract(f.explanation, '$.weak_evidence') AS weak,"
        " v.cvss_vector, v.cvss_score, v.kev, v.published, v.summary"
        " FROM findings f JOIN vulns v ON v.id=f.vuln_id"
        " LEFT JOIN components c ON c.host_id=f.host_id AND c.key=f.component_key"
        f" WHERE f.state IN ({ph}) AND f.verdict IN ('affected','possibly-affected')"
        " AND (v.cvss_vector LIKE '%AV:N%' OR v.cvss_vector LIKE '%AV:L%' OR c.class='kernel')",
        ACTIVE_STATES)
    by_host: dict = {}
    for r in rows:
        if r["weak"] in ("subsystem-absent", "unbounded"):
            continue  # weak evidence does not build a path
        c = classify(r)
        if c is None:
            continue
        h = by_host.setdefault(r["host_id"], {"entry": [], "escalation": [], "units": {"entry": set(), "escalation": set()}})
        h[c[0]].append(_item(r, c[1]))
        h["units"][c[0]].add(unit_id(_unit_key(r)))
    if not by_host:
        return []
    hosts = {r["id"]: r for r in db.q("SELECT id, labels, eol FROM hosts WHERE id IN (%s)" % ",".join("?" * len(by_host)),
                                      list(by_host))}
    out = []
    for hid, h in by_host.items():
        if not h["entry"]:
            continue  # local escalations alone are not a path from outside
        labels = loads(hosts[hid]["labels"], {}) if hid in hosts else {}
        exposure = (labels or {}).get("exposure") or "unknown"
        entries = _ordered(h["entry"])
        escal = _ordered(h["escalation"])
        fresh = [e for e in entries if _age_days(e["published"], now) < FRESH_DAYS]
        to_root = bool(escal)
        internet = exposure == "internet"
        kind = "remote-to-root" if to_root else "remote-entry"
        priority = "P1" if internet and (to_root or any(e["kev"] for e in entries) or fresh) else \
            "P2" if internet or to_root else "P3"
        e0 = entries[0]
        story = (f"{e0['component']} {e0['vuln']} (network, no authentication)"
                 + (f" then {escal[0]['component']} {escal[0]['vuln']} (local privilege escalation)" if to_root else "")
                 + (": remote code execution to root" if to_root else ": remote compromise of the service")
                 + ("" if internet else f"; exposure '{exposure}'"))
        out.append({
            "host": hid, "kind": kind, "priority": priority, "exposure": exposure, "story": story,
            "fresh": bool(fresh), "newest_entry_published": max((e["published"] or "" for e in entries), default="") or None,
            "kev": any(i["kev"] for i in entries + escal),
            "entries": entries[:LISTED], "entry_count": len(entries),
            "escalations": escal[:LISTED], "escalation_count": len(escal),
            "fix_units": {"entry": sorted(h["units"]["entry"]), "escalation": sorted(h["units"]["escalation"])},
            "confidence": "high" if e0["verdict"] == "affected" and (not to_root or escal[0]["verdict"] == "affected")
            and (not to_root or escal[0]["basis"] == "cvss") else "low",
        })
    order = {"P1": 0, "P2": 1, "P3": 2}
    out.sort(key=lambda p: (order[p["priority"]], p["kind"] != "remote-to-root", not p["fresh"], not p["kev"],
                            p["host"]))
    return out
