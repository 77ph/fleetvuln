"""Drives correlation: full per-host passes after inventory changes and
delta passes for vulnerabilities that changed since the last cycle."""
from __future__ import annotations

import traceback
from typing import Optional

from ..db import Database, SYSTEM, loads
from ..findings import Findings
from .engine import Correlator


def _host_components(db: Database, host_id: str) -> list:
    return db.q("SELECT * FROM components WHERE host_id=? ORDER BY id", (host_id,))


def iter_evaluations(correlator: Correlator, ctx, comps: list, vuln_ids: Optional[set] = None,
                     component: Optional[str] = None):
    """(component, vuln_id, Evaluation) for every candidate pair: the single definition of what a host is
    evaluated against, shared by the correlation run and the explain API."""
    has_kernel_pkg = any(c["class"] == "kernel" and c["pkg_type"] for c in comps)
    kw = correlator.keyword_candidates(comps, vuln_ids)
    for comp in comps:
        if component and component not in (comp["key"], comp["name"], comp["source_name"]):
            continue
        if has_kernel_pkg and correlator.is_kernel_package(comp):
            continue
        if loads(comp["extra"], {}).get("superseded_by_binary"):
            continue  # the binary was rebuilt/replaced in place: its own component carries the findings
        cands = correlator.candidates(ctx, comp, vuln_ids)
        for (cid, vid), ev_rows in kw.items():
            if cid == comp["id"] and vid not in cands:
                cands[vid] = {"keyword": ev_rows}
        for vid, rows in sorted(cands.items()):
            yield comp, vid, correlator.evaluate(ctx, comp, vid, rows)


def correlate_host(db: Database, host, findings: Findings, correlator: Correlator,
                   vuln_ids: Optional[set] = None, log=None) -> dict:
    """Correlate one host; ``vuln_ids`` limits the pass to changed vulnerabilities."""
    ctx = correlator.host_context(host)
    comps = _host_components(db, host["id"])
    stats = {"evaluated": 0, "created": 0, "updated": 0, "remediated": 0, "withdrawn": 0, "reopened": 0, "verdict-changed": 0}
    seen: set = set()
    for comp, vid, ev in iter_evaluations(correlator, ctx, comps, vuln_ids):
        stats["evaluated"] += 1
        seen.add((comp["key"], vid))
        r = findings.apply_evaluation(host, comp, ev)
        if r:
            stats[r] = stats.get(r, 0) + 1
    # existing findings for vulns in scope that no longer have any candidate data
    q = "SELECT f.* FROM findings f WHERE f.host_id=? AND f.verdict<>'not-affected'"
    for f in db.q(q, (host["id"],)):
        if vuln_ids is not None and f["vuln_id"] not in vuln_ids:
            continue
        if (f["component_key"], f["vuln_id"]) in seen:
            continue
        comp = db.one("SELECT * FROM components WHERE host_id=? AND key=?", (host["id"], f["component_key"]))
        if comp is None:
            stats["remediated"] += findings.component_gone(host, f["component_key"])
            continue
        from .engine import Evaluation
        sup = loads(comp["extra"], {}).get("superseded_by_binary")
        if sup:
            ev = Evaluation(f["vuln_id"], "not-affected", f["strategy"], "medium",
                            f"package superseded: its program was rebuilt or replaced in place ({sup.get('path')} reports "
                            f"{sup.get('version')}); the binary's own component carries the findings")
        else:
            ev = Evaluation(f["vuln_id"], "not-affected", f["strategy"], "medium",
                            "advisory data no longer lists this component as affected (withdrawn or revised)")
        r = findings.apply_evaluation(host, comp, ev)
        if r:
            stats[r] = stats.get(r, 0) + 1
    return stats


def changed_vulns(db: Database, since_seq: int, until_seq: Optional[int] = None) -> set:
    if until_seq is None:
        return {r["id"] for r in db.q("SELECT id FROM vulns WHERE seq>?", (since_seq,))}
    return {r["id"] for r in db.q("SELECT id FROM vulns WHERE seq>? AND seq<=?", (since_seq, until_seq))}


def correlate(db: Database, since_seq: Optional[int] = None, host_ids: Optional[list] = None, log=print,
              until_seq: Optional[int] = None) -> dict:
    """Correlate the fleet.

    * hosts whose inventory changed after ``since_seq`` (or all hosts when
      ``since_seq`` is None): full pass;
    * other hosts: only vulnerabilities whose data changed after ``since_seq``.
    """
    try:  # the built-in advisories of services open without authentication (data/exposures.json)
        from .. import noauth
        noauth.sync_catalog(db)
    except Exception as e:  # never fail the run on it
        log(f"correlate: exposure catalog: {e}")
    findings = Findings(db)
    correlator = Correlator(db, findings.policy)
    total: dict = {"hosts": 0}
    hosts = db.q("SELECT * FROM hosts ORDER BY id")
    if host_ids:
        hosts = [h for h in hosts if h["id"] in host_ids]
    vset = changed_vulns(db, since_seq, until_seq) if since_seq is not None else None
    for h in hosts:
        full = since_seq is None or h["seq"] > since_seq
        if not full and not vset:
            continue
        try:
            st = correlate_host(db, h, findings, correlator, None if full else vset, log)
        except Exception as e:  # one broken host must not fail the fleet
            log(f"correlate: host {h['id']}: {e}\n{traceback.format_exc(limit=8)}")
            total.setdefault("errors", []).append({"host": h["id"], "error": str(e)[:300]})
            # its delta would otherwise be lost: mark the host changed so the next cycle does a full pass
            with db.tx() as c:
                c.execute("UPDATE hosts SET seq=? WHERE id=?", (db.next_seq(), h["id"]))
            continue
        total["hosts"] += 1
        for k, v in st.items():
            total[k] = total.get(k, 0) + v
    try:  # remediated or withdrawn findings may have answered an escalation
        answered = findings.answer_escalations(SYSTEM, {h["id"] for h in hosts})
        if answered:
            total["escalations_answered"] = answered
    except Exception as e:  # never fail the run on it
        log(f"correlate: answering escalations: {e}")
    return total
