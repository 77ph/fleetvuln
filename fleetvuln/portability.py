"""Export / import as plain JSON (R-INV-8, R-NFR-7).

Vulnerability data is not exported (it is re-derivable from public feeds);
everything that is *yours* is: hosts, components, findings with their triage
state and rationale, mitigations, escalations, policy and config.
"""
from __future__ import annotations

from typing import Any

from . import __version__, config as cfgmod
from .db import Actor, Database, dumps, loads, now, redact

FORMAT = "fleetvuln-export/1"


def export_all(db: Database, include_audit: bool = False) -> dict:
    hosts = []
    for h in db.q("SELECT * FROM hosts ORDER BY id"):
        d = dict(h)
        for k in ("labels", "groups_", "reachability", "facts", "distro_ecosystems"):
            d[k] = loads(d[k], None)
        d["groups"] = d.pop("groups_")
        d["aliases"] = [dict(a) for a in db.q("SELECT alias, kind FROM host_aliases WHERE host_id=?", (h["id"],))]
        d["components"] = [dict(c, extra=loads(c["extra"], {})) for c in
                           db.q("SELECT * FROM components WHERE host_id=? ORDER BY id", (h["id"],))]
        for c in d["components"]:
            c.pop("id", None)
            c.pop("host_id", None)
        hosts.append(d)
    findings = []
    for f in db.q("SELECT * FROM findings ORDER BY id"):
        d = dict(f)
        for k in ("explanation", "remediation", "mitigations", "rationale"):
            d[k] = loads(d[k], None)
        findings.append(d)
    out: dict[str, Any] = {
        "format": FORMAT, "exported_at": now(), "fleetvuln_version": __version__,
        "config": redact(cfgmod.export(db)),
        "hosts": hosts,
        "findings": findings,
        "mitigations": [dict(m, scope=loads(m["scope"], {})) for m in db.q("SELECT * FROM mitigations ORDER BY id")],
        "escalations": [dict(e) for e in db.q("SELECT * FROM escalations ORDER BY id")],
    }
    if include_audit:
        out["audit"] = [dict(a, before=loads(a["before"]), after=loads(a["after"]), details=loads(a["details"]))
                        for a in db.q("SELECT * FROM audit ORDER BY seq")]
    return out


def import_all(db: Database, doc: dict, actor: Actor) -> dict:
    if doc.get("format") != FORMAT:
        raise ValueError(f"unsupported format {doc.get('format')!r} (expected {FORMAT})")
    stats = {"hosts": 0, "components": 0, "findings": 0, "mitigations": 0}
    if doc.get("config"):
        cfgmod.apply(db, {k: v for k, v in doc["config"].items() if k != "components"}, actor, source="import")
    with db.tx() as c:
        for h in doc.get("hosts", []):
            comps = h.pop("components", [])
            aliases = h.pop("aliases", [])
            h["groups_"] = h.pop("groups", [])
            for k in ("labels", "groups_", "reachability", "facts", "distro_ecosystems"):
                h[k] = dumps(h.get(k)) if h.get(k) is not None else None
            h["labels"] = h["labels"] or "{}"
            h["groups_"] = h["groups_"] or "[]"
            h["facts"] = h["facts"] or "{}"
            h["seq"] = db.next_seq()
            cols = [k for k in h if k in _HOST_COLS]
            c.execute(f"INSERT OR REPLACE INTO hosts({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                      [h[k] for k in cols])
            for a in aliases:
                c.execute("INSERT OR IGNORE INTO host_aliases(host_id, alias, kind) VALUES (?,?,?)", (h["id"], a["alias"], a["kind"]))
            c.execute("DELETE FROM components WHERE host_id=?", (h["id"],))
            for comp in comps:
                comp["extra"] = dumps(comp.get("extra") or {})
                comp["host_id"] = h["id"]
                ks = [k for k in comp if k in _COMP_COLS]
                c.execute(f"INSERT INTO components({', '.join(ks)}) VALUES ({', '.join('?' * len(ks))})", [comp[k] for k in ks])
                stats["components"] += 1
            stats["hosts"] += 1
        for m in doc.get("mitigations", []):
            m = dict(m)
            m["scope"] = dumps(m["scope"])
            m["seq"] = db.next_seq()
            ks = [k for k in m if k in _MIT_COLS]
            c.execute(f"INSERT OR REPLACE INTO mitigations({', '.join(ks)}) VALUES ({', '.join('?' * len(ks))})", [m[k] for k in ks])
            stats["mitigations"] += 1
        for f in doc.get("findings", []):
            f = dict(f)
            f.pop("id", None)
            for k in ("explanation", "remediation", "mitigations", "rationale"):
                f[k] = dumps(f.get(k)) if f.get(k) is not None else (None if k in ("rationale", "remediation") else "[]")
            f["seq"] = db.next_seq()
            ks = [k for k in f if k in _FIND_COLS]
            c.execute(f"INSERT OR REPLACE INTO findings({', '.join(ks)}) VALUES ({', '.join('?' * len(ks))})", [f[k] for k in ks])
            stats["findings"] += 1
        db.audit(actor, "data.import", "fleet", "*", None, stats, reason=f"import of {doc.get('exported_at')}")
    return stats


_HOST_COLS = {"id", "name", "kind", "machine_id", "os_id", "os_version", "os_codename", "os_pretty", "os_family", "eol",
              "distro_ecosystems", "arch", "kernel_release", "kernel_version", "reachability", "labels", "groups_", "facts",
              "last_inventory_at", "inventory_source", "last_collect_error", "created_at", "updated_at", "seq"}
_COMP_COLS = {"host_id", "key", "class", "name", "version", "pkg_type", "source_name", "source_version", "ecosystem",
              "upstream", "cpe", "path", "detection", "arch", "extra"}
_MIT_COLS = {"id", "title", "kind", "rationale", "scope", "effect", "severity_cap", "active", "review_at", "created_by",
             "created_at", "retired_at", "retired_reason", "seq"}
_FIND_COLS = {"host_id", "component_key", "vuln_id", "verdict", "strategy", "explanation", "fix_version", "remediation",
              "state", "applicability", "state_reason", "review_at", "severity", "effective_severity", "priority",
              "mitigations", "rationale", "miss", "reopen_count", "first_seen", "updated_at", "verdict_changed_at", "seq",
              "created_seq"}
