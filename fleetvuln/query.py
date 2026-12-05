"""Shared finding filters and grouped counts (CLI and API).

Every dimension maps to a fixed SQL expression from an allow-list: user input selects dimensions and binds
values, it never becomes SQL text.  Derived dimensions spare callers from joining or parsing JSON themselves:
``class`` is the component class (prefix of the component key), ``weak_evidence``, ``distro_status`` (the
distribution's triage, e.g. no-dsa) and ``via``/``action`` come from the explanation and remediation documents, ``kev`` from the advisory.
"""
from __future__ import annotations

import re
from typing import Callable, Optional

from .findings import OPEN_STATES

DIMENSIONS = {
    "verdict": "f.verdict",
    "state": "f.state",
    "priority": "COALESCE(f.priority, '')",
    "strategy": "f.strategy",
    "severity": "COALESCE(f.severity, '')",
    "effective_severity": "COALESCE(f.effective_severity, '')",
    "applicability": "COALESCE(f.applicability, '')",
    "host": "f.host_id",
    "vuln": "f.vuln_id",
    "component": "f.component_key",
    "class": "CASE WHEN instr(f.component_key, ':') > 0"
             " THEN substr(f.component_key, 1, instr(f.component_key, ':') - 1) ELSE f.component_key END",
    "weak_evidence": "COALESCE(json_extract(f.explanation, '$.weak_evidence'), '')",
    "distro_status": "COALESCE(json_extract(f.explanation, '$.distro_note.status'), '')",
    "via": "COALESCE(json_extract(f.remediation, '$.via'), '')",
    "action": "COALESCE(json_extract(f.remediation, '$.action'), '')",
    "kev": "COALESCE(v.kev, 0)",
    "miss": "f.miss",
}
# dimensions usable as exact-match filters (comma list = any of)
FILTERS = ("verdict", "state", "priority", "strategy", "severity", "effective_severity", "applicability",
           "host", "vuln", "class", "weak_evidence", "distro_status", "via", "action")
FROM = "FROM findings f LEFT JOIN vulns v ON v.id=f.vuln_id LEFT JOIN hosts h ON h.id=f.host_id"
MAX_GROUPS = 1000
_LABEL_KEY = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


class QueryError(ValueError):
    pass


def finding_where(get_list: Callable[[str], list], get_bool: Callable[[str], Optional[bool]],
                  get: Callable[[str], Optional[str]]) -> tuple[list, list]:
    """WHERE terms for the shared finding filters.  The accessors read one request/CLI parameter each."""
    where, params = [], []
    for name in FILTERS:
        vals = get_list(name)
        if vals:
            where.append(f"{DIMENSIONS[name]} IN ({','.join('?' * len(vals))})"); params += vals
    op = get_bool("open")
    if op is not None:
        where.append(f"f.state {'' if op else 'NOT '}IN ({','.join('?' * len(OPEN_STATES))})")
        params += list(OPEN_STATES)
    if get_bool("miss"):
        where.append("f.miss=1")
    if get_bool("kev") is not None:
        where.append("COALESCE(v.kev,0)=?"); params.append(int(get_bool("kev")))
    if get("component"):
        where.append("f.component_key LIKE ? ESCAPE '\\'")
        params.append("%" + re.sub(r"([%_\\])", r"\\\1", get("component")) + "%")
    if get("summary"):
        where.append("v.summary LIKE ? ESCAPE '\\'")
        params.append("%" + re.sub(r"([%_\\])", r"\\\1", get("summary")) + "%")
    for lab in get_list("label"):
        k, sep, val = lab.partition(":")
        if not sep or not _LABEL_KEY.match(k):
            raise QueryError(f"label filter must be key:value with key [A-Za-z0-9_.-]: {lab[:80]!r}")
        where.append("json_extract(h.labels, ?) = ?"); params += [f"$.{k}", val]
    return where, params


def parse_dimensions(by: list) -> list:
    if not by:
        raise QueryError("give at least one dimension to group by")
    if len(by) > 4:
        raise QueryError("at most 4 group-by dimensions")
    by = [d.replace("-", "_") if isinstance(d, str) else d for d in by]  # the filter flags spell them with '-'
    bad = [d for d in by if d not in DIMENSIONS]
    if bad:
        raise QueryError(f"unknown dimension {bad[0][:40]!r}; one of: {', '.join(DIMENSIONS)}")
    return list(dict.fromkeys(by))


def finding_stats(db, by: list, where: list, params: list, top: int = 50) -> dict:
    """Counts of findings grouped by up to four dimensions, largest first, plus the total that matched."""
    dims = parse_dimensions(by)
    top = max(1, min(int(top), MAX_GROUPS))
    cond = (" WHERE " + " AND ".join(where)) if where else ""
    cols = ", ".join(f"{DIMENSIONS[d]} AS d{i}" for i, d in enumerate(dims))
    grp = ", ".join(f"d{i}" for i in range(len(dims)))
    rows = db.q(f"SELECT {cols}, COUNT(*) AS n {FROM}{cond} GROUP BY {grp} ORDER BY n DESC, {grp} LIMIT ?",
                params + [top + 1])
    total = db.one(f"SELECT COUNT(*) AS n {FROM}{cond}", params)["n"]
    groups = [dict({d: r[f"d{i}"] for i, d in enumerate(dims)}, count=r["n"]) for r in rows[:top]]
    return {"by": dims, "total": total, "groups": groups, "truncated": len(rows) > top}
