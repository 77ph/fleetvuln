"""The per-cycle briefing (R-API-7) and coverage gaps (R-TRI-6, R-UI-3).

The briefing is compact and action-oriented: findings that need a decision
are grouped into *remediation units* ("upgrade openssh to X on hosts A, B
fixes CVE-1, CVE-2"), so an agent spends tokens on judgment, not on
reassembling context.  Everything listed links back to queryable ids.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from . import config as cfgmod
from .cvss import sev_rank
from .db import Database, loads, now, parse_ts
from .findings import OPEN_STATES
from .inventory import KNOWN, host_is_stale
from .policy import load_policy
from .versions import compare

PRIO_ORDER = {"P1": 0, "P2": 1, "P3": 2, "P4": 3, "below-threshold": 9}


def _third_party_packages(db: Database, corr, out: list) -> None:
    """Packages another vendor built (#45): the distribution's advisories are not applied to them, so say which
    ones, and whether any upstream data can judge them instead."""
    from .correlate.engine import ORIGINS, package_origin
    conds, params = [], []
    for marker in ORIGINS["deb"]["version_markers"]:
        conds.append("(c.pkg_type='deb' AND c.version LIKE ?)"); params.append(f"%{marker}%")
    for dom in ORIGINS["deb"]["vendor_domains"]:
        conds.append("(c.pkg_type='deb' AND c.extra LIKE ?)"); params.append(f"%{dom}%")
    conds.append("(c.pkg_type='rpm' AND c.extra LIKE '%\"vendor\"%')")
    for r in db.q("SELECT c.*, h.os_id FROM components c JOIN hosts h ON h.id=c.host_id WHERE c.class='package' AND ("
                  + " OR ".join(conds) + ") ORDER BY c.host_id, c.name", params):
        origin = package_origin(r, r["os_id"] or "")
        if origin:
            out.append({"host": r["host_id"], "package": r["name"], "version": r["version"], "origin": origin,
                        "upstream_data": corr.has_upstream_identity(r),
                        "hint": "judged by upstream version ranges, not by the distribution's advisories"
                        if corr.has_upstream_identity(r) else
                        "no upstream identity known: no vulnerability data applies to it (declare a component or "
                        "a CPE to cover it)"})


def coverage(db: Database) -> dict:
    pol = load_policy(db)
    stale_days = int(pol["defaults"].get("stale_inventory_days", 7))
    from .correlate.engine import Correlator
    corr = Correlator(db, pol)
    out: dict = {"stale_inventory": [], "never_inventoried": [], "collect_errors": [], "no_distro_feed": [],
                 "eol_hosts": [], "unidentified_components": [], "versionless_components": [],
                 "unknown_findings": 0, "unchecked_packages_on_uncovered_hosts": {}, "collector_warnings": {},
                 "reboot_pending": [], "duplicate_machine_ids": [], "awaiting_distro_feed": [], "awaiting_ecosystem_feed": [], "feeds_never_synced": [], "package_binary_drift": [],
                 "third_party_packages": [], "livepatched_hosts": [], "public_listeners": [],
                 "replaced_binaries_running": [], "autoload_kernel_modules": [], "exposure_not_collected": []}
    _third_party_packages(db, corr, out["third_party_packages"])
    for r in db.q("SELECT host_id, name, version, path, extra FROM components WHERE class='source-build'"):
        ex = loads(r["extra"], {})
        if ex.get("drift_from_package") or ex.get("embedded_in") or ex.get("bundled_in_package"):
            out["package_binary_drift"].append({
                "host": r["host_id"], "component": r["name"], "version": r["version"], "path": r["path"],
                "kind": "rebuilt-in-place" if ex.get("drift_from_package") else
                        "bundled-in-other-package" if ex.get("bundled_in_package") else "vendored-static-library",
                "package": ex.get("drift_from_package") or ex.get("bundled_in_package"), "package_version": ex.get("package_version"),
                "hint": "the package database does not describe what runs here; distro updates will not fix it"})
    for r in db.q("SELECT host_id, name, version, extra FROM components WHERE class='package' AND extra LIKE ?",
                  ('%binary_version_mismatch%',)):
        mm = loads(r["extra"], {}).get("binary_version_mismatch") or {}
        out["package_binary_drift"].append({
            "host": r["host_id"], "component": r["name"], "version": mm.get("binary_version"), "path": mm.get("path"),
            "kind": "binary-version-differs-within-packaging", "package": r["name"], "package_version": r["version"],
            "hint": "informational: usually packaging (snapshots, patched builds, distro patch levels); the package "
                    "verdict is kept. Investigate only if the binary may have been replaced by a different build"})
    feeds_cfg = cfgmod.get(db, "feeds")
    for name in ("nvd", "kev"):
        if (feeds_cfg.get(name) or {}).get("enabled", True):
            st = db.one("SELECT last_success, status FROM feed_state WHERE source=?", (name,))
            if st is None or not st["last_success"]:
                out["feeds_never_synced"].append({"feed": name, "status": st["status"] if st else "never run",
                                                  "impact": "source builds / EOL fallback / KEV priority incomplete"
                                                  if name == "nvd" else "known-exploited prioritisation unavailable"})
    if (feeds_cfg.get("redhat-vex") or {}).get("enabled", True):
        from .feeds.redhat_vex import BOOTSTRAP_HINT, RHEL_COMPATIBLE
        st = db.one("SELECT last_success, status FROM feed_state WHERE source='redhat-vex'")
        if (st is None or not st["last_success"]) and db.one(
                f"SELECT 1 FROM hosts WHERE os_id IN ({','.join('?' * len(RHEL_COMPATIBLE))}) LIMIT 1", RHEL_COMPATIBLE):
            out["feeds_never_synced"].append({"feed": "redhat-vex", "status": st["status"] if st else "never run",
                                              "impact": "unfixed and won't-fix CVEs on RHEL-family hosts are not shown",
                                              "hint": BOOTSTRAP_HINT})
    # application dependencies (lock files, pip, extensions) of an ecosystem whose OSV data never arrived: they are
    # not checked yet, and their zero findings must not read as clean
    from .feeds.osv import _ECOSYSTEM
    osv_on = (feeds_cfg.get("osv") or {}).get("enabled", True)
    for r in db.q("SELECT ecosystem, COUNT(*) AS n, COUNT(DISTINCT host_id) AS h FROM components"
                  " WHERE class='ecosystem' AND ecosystem IS NOT NULL GROUP BY ecosystem ORDER BY ecosystem"):
        if not _ECOSYSTEM.fullmatch(r["ecosystem"]):
            continue  # not an OSV ecosystem (WordPress:Plugin and the like come from NVD)
        st = db.one("SELECT last_success, status FROM feed_state WHERE source=?", (f"osv:{r['ecosystem']}",))
        if st is None or not st["last_success"]:
            out["awaiting_ecosystem_feed"].append({
                "ecosystem": r["ecosystem"], "components": r["n"], "hosts": r["h"],
                "status": st["status"] if st else "never run",
                "hint": ("fleetvuln feeds sync osv" if osv_on else "the osv feed is disabled: enable it, then "
                         "fleetvuln feeds sync osv") + "; these components are not checked until then"})
    from .exposure import describe, host_exposure
    for h in db.q("SELECT id, kind, labels, facts FROM hosts ORDER BY id"):
        if h["kind"] == "image":
            continue
        f = loads(h["facts"], {}) or {}
        e = host_exposure(f)
        if e["derived"] == "unknown":
            out["exposure_not_collected"].append(h["id"])
        if e["public"]:
            label = (loads(h["labels"], {}) or {}).get("exposure")
            out["public_listeners"].append({
                "host": h["id"], "listeners": [describe(x) for x in e["public"][:20]], "count": len(e["public"]),
                "label": label, "note": e["note"],
                "hint": None if label else "no 'exposure' label: the listeners say internet (set the label to confirm "
                                           "or override)"})
        gone = [describe(x) for x in e["listeners"] if (x.get("exe") or "").endswith(" (deleted)")]
        if gone:  # upgraded on disk, still running the old code: a restart finishes the update
            out["replaced_binaries_running"].append({"host": h["id"], "listeners": gone[:20],
                                                     "hint": "restart these services: the running code is the "
                                                             "version from before the last upgrade"})
        mods = {k[5:]: v for k, v in f.items() if k.startswith("kmod.") and v in ("loaded", "loadable",
                                                                                "loadable-blacklisted", "builtin")}
        if mods:
            out["autoload_kernel_modules"].append({
                "host": h["id"], "modules": mods,
                "hint": "an unprivileged socket() can load these: 'install <module> /bin/false' in /etc/modprobe.d "
                        "blocks it where the protocol is not used ('blacklist' does not)"})
    for h in db.q("SELECT id, facts FROM hosts WHERE facts LIKE '%livepatch%' ORDER BY id"):
        lp = (loads(h["facts"], {}) or {}).get("livepatch")
        if lp:  # kernel findings there may already be fixed in memory (#44)
            out["livepatched_hosts"].append({"host": h["id"], "patches": str(lp)[:300],
                                             "hint": "kernel findings may already be live-patched: check the "
                                                     "provider's status (canonical-livepatch status, kpatch list)"})
    for h in db.q("SELECT * FROM hosts ORDER BY id"):
        if not h["last_inventory_at"]:
            out["never_inventoried"].append(h["id"])
            continue
        if host_is_stale(h, stale_days):
            out["stale_inventory"].append({"host": h["id"], "last_inventory_at": h["last_inventory_at"]})
        if h["last_collect_error"]:
            out["collect_errors"].append({"host": h["id"], "error": h["last_collect_error"]})
        if h["eol"]:
            d = loads(h["distro_ecosystems"], {}) or {}
            out["eol_hosts"].append({"host": h["id"], "os": h["os_pretty"] or f"{h['os_id']} {h['os_version']}",
                                     "eol_date": d.get("eol_date")})
        facts = loads(h["facts"], {}) or {}
        if facts.get("reboot_pending"):
            out["reboot_pending"].append({"host": h["id"], "running": h["kernel_release"], "installed": facts["reboot_pending"]})
        if facts.get("collector_warnings"):
            out["collector_warnings"][h["id"]] = facts["collector_warnings"][:20]
        if h["kind"] in ("host", "image") and h["os_id"]:
            ctx = corr.host_context(h)
            if ctx.awaiting:
                out["awaiting_distro_feed"].append({"host": h["id"], "families": ctx.awaiting,
                                                    "hint": "sync the osv feed; packages are not checked until then"})
            elif not ctx.ecosystems:
                out["no_distro_feed"].append({"host": h["id"], "os": f"{h['os_id']} {h['os_version']}",
                                              "patterns": (loads(h["distro_ecosystems"], {}) or {}).get("patterns", [])})
                n_pk = db.one("SELECT COUNT(*) FROM components WHERE host_id=? AND class='package'", (h["id"],))[0]
                checkable = 0
                for c in db.q("SELECT * FROM components WHERE host_id=? AND class='package'", (h["id"],)):
                    if corr.has_upstream_identity(c) and c["upstream"] in KNOWN:
                        checkable += 1
                out["unchecked_packages_on_uncovered_hosts"][h["id"]] = {"packages": n_pk, "upstream_checkable": checkable}
    for c in db.q("SELECT host_id, key, name, version, path, cpe, upstream, detection FROM components"
                  " WHERE class IN ('source-build','firmware') ORDER BY host_id, key"):
        ident_known = bool(c["cpe"]) or c["upstream"] in KNOWN
        if not ident_known:
            out["unidentified_components"].append({"host": c["host_id"], "component": c["key"], "name": c["name"],
                                                   "hint": "declare a cpe (vendor:product) or add an alias"})
        if not c["version"]:
            out["versionless_components"].append({"host": c["host_id"], "component": c["key"], "detection": c["detection"]})
    out["unknown_findings"] = db.one("SELECT COUNT(*) FROM findings WHERE verdict='unknown' AND state IN (%s)"
                                     % ",".join("?" * len(OPEN_STATES)), OPEN_STATES)[0]
    for r in db.q("SELECT machine_id, GROUP_CONCAT(id) AS ids, COUNT(*) AS n FROM hosts WHERE machine_id IS NOT NULL"
                  " AND machine_id<>'' GROUP BY machine_id HAVING n>1"):
        out["duplicate_machine_ids"].append({"machine_id": r["machine_id"], "hosts": r["ids"].split(",")})
    return out


def feed_health(db: Database) -> list[dict]:
    out = []
    for r in db.q("SELECT * FROM feed_state ORDER BY source"):
        last = parse_ts(r["last_success"])
        age_h = round((datetime.now(timezone.utc) - last).total_seconds() / 3600, 1) if last else None
        out.append({"source": r["source"], "status": r["status"], "last_success": r["last_success"],
                    "age_hours": age_h, "error": r["error"], "stale": age_h is None or age_h > 48})
    return out


def _component_of(f) -> dict:
    keys = f.keys() if hasattr(f, "keys") else f
    if "comp" in keys:  # selected with json_extract: the full explanation is not loaded
        return loads(f["comp"], {}) or {}
    return (loads(f["explanation"], {}) or {}).get("component", {})


def _unit_key(f, rem: Optional[dict] = None, comp: Optional[dict] = None) -> tuple:
    rem = rem if rem is not None else (loads(f["remediation"], {}) or {})
    comp = comp if comp is not None else _component_of(f)
    return (rem.get("action") or "investigate", rem.get("package") or rem.get("component") or comp.get("name"),
            f["verdict"] if f["verdict"] == "unknown" else "",
            f["component_key"].split(":")[1] if f["component_key"].startswith("package:") else "")  # deb/rpm/apk


UNIT_IDS_LISTED = 200   # finding ids carried by a unit in the briefing (the rest: by its "unit" id)
UNIT_VULNS_LISTED = 25
LIST_LIMIT = 50          # escalations, review_due
PATHS_LISTED = 20        # attack paths (most urgent first)


def unit_id(key: tuple) -> str:
    """A stable name for a remediation unit: action|target|unknown-marker|package type."""
    return "|".join("" if x is None else str(x) for x in key)


def _needs_rows(db: Database) -> list:
    # only the columns units need: the explanation JSON of every open finding is not loaded (fleet scale)
    return db.q("SELECT f.id, f.host_id, f.vuln_id, f.verdict, f.priority, f.severity, f.remediation,"
                " f.component_key, json_extract(f.explanation, '$.component') AS comp, v.kev"
                " FROM findings f LEFT JOIN vulns v ON v.id=f.vuln_id"
                " WHERE f.state='new' AND f.priority<>'below-threshold' ORDER BY f.id")


def unit_finding_ids(db: Database, unit: str) -> Optional[list]:
    """All finding ids of a remediation unit as the briefing forms it now; None if there is no such unit."""
    ids = [f["id"] for f in _needs_rows(db) if unit_id(_unit_key(f)) == unit]
    return ids or None


def remediation_units(rows: list, limit: Optional[int] = 40, totals: Optional[dict] = None) -> list[dict]:
    units: dict[tuple, dict] = {}
    for f in rows:
        rem = loads(f["remediation"], {}) or {}  # parsed once per row
        comp = _component_of(f)
        k = _unit_key(f, rem, comp)
        u = units.get(k)
        if u is None:
            u = units[k] = {"unit": unit_id(k), "action": k[0], "target": k[1], "to": None, "pkg_type": k[3] or None, "note": rem.get("note"),
                            "via": rem.get("via"), "priority": f["priority"], "kev": False, "max_severity": "unknown",
                            "verdicts": set(), "hosts": set(), "vulns": set(), "finding_ids": [],
                            "component_class": comp.get("class"), "paths": set()}
        to = rem.get("to")
        scheme = {"deb": "dpkg", "rpm": "rpm", "apk": "apk"}.get(u["pkg_type"] or "", "generic")
        if to and (u["to"] is None or compare(scheme, to, u["to"])[0] > 0):
            u["to"] = to  # one action per package: upgrade to the highest required fixed version
        u["hosts"].add(f["host_id"])
        u["vulns"].add(f["vuln_id"])
        u["finding_ids"].append(f["id"])
        u["verdicts"].add(f["verdict"])
        if comp.get("path"):
            u["paths"].add(comp["path"])
        if PRIO_ORDER.get(f["priority"], 9) < PRIO_ORDER.get(u["priority"], 9):
            u["priority"] = f["priority"]
        if sev_rank(f["severity"]) > sev_rank(u["max_severity"]):
            u["max_severity"] = f["severity"]
        if f["kev"]:
            u["kev"] = True
    out = []
    for u in units.values():
        out.append({**u, "hosts": sorted(u["hosts"]), "vulns": sorted(u["vulns"])[:UNIT_VULNS_LISTED],
                    "vuln_count": len(u["vulns"]), "verdicts": sorted(u["verdicts"]), "paths": sorted(u["paths"])[:10],
                    "finding_ids": u["finding_ids"][:UNIT_IDS_LISTED], "finding_count": len(u["finding_ids"]),
                    # explicit: an agent must not take the listed ids for the whole unit
                    "finding_ids_truncated": len(u["finding_ids"]) > UNIT_IDS_LISTED,
                    "vulns_truncated": len(u["vulns"]) > UNIT_VULNS_LISTED})
    out.sort(key=lambda u: (PRIO_ORDER.get(u["priority"], 9), not u["kev"], -sev_rank(u["max_severity"]), -u["vuln_count"]))
    if totals is not None:
        totals["units"] = len(out)
        by_prio: dict = {}
        for u in out:
            by_prio[u["priority"]] = by_prio.get(u["priority"], 0) + 1
        totals["units_by_priority"] = by_prio
    return out if limit is None else out[:limit]


def build(db: Database, since: Optional[int] = None, limit: int = 40) -> dict:
    until = db.current_seq()
    if since is None:
        r = db.one("SELECT to_seq FROM cycles WHERE status='ok' AND to_seq IS NOT NULL ORDER BY id DESC LIMIT 1 OFFSET 1")
        since = r["to_seq"] if r else 0
    open_ph = ",".join("?" * len(OPEN_STATES))
    needs = _needs_rows(db)
    unit_totals: dict = {}
    units = remediation_units(needs, None, unit_totals)
    counts = {}
    for r in db.q(f"SELECT priority, verdict, COUNT(*) n FROM findings WHERE state IN ({open_ph}) GROUP BY priority, verdict",
                  OPEN_STATES):
        counts.setdefault(r["priority"] or "-", {})[r["verdict"]] = r["n"]
    states = {r["state"]: r["n"] for r in db.q("SELECT state, COUNT(*) n FROM findings GROUP BY state")}
    new_since = db.one("SELECT COUNT(*) FROM findings WHERE created_seq>?", (since,))[0]
    changes = []
    change_where = ("FROM audit WHERE cseq>? AND actor_kind='system' AND object_type='finding'"
                    " AND action IN ('finding.reopen','finding.verdict','finding.state')")
    changes_total = db.one(f"SELECT COUNT(*) {change_where}", (since,))[0]
    for a in db.q(f"SELECT * {change_where} ORDER BY seq DESC LIMIT 60", (since,)):
        changes.append({"finding_id": int(a["object_id"]), "action": a["action"], "from": loads(a["before"]),
                        "to": loads(a["after"]), "reason": a["reason"], "ts": a["ts"]})
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    review_due = [{"finding_id": r["id"], "state": r["state"], "review_at": r["review_at"], "vuln": r["vuln_id"],
                   "host": r["host_id"], "reason": r["state_reason"]}
                  for r in db.q("SELECT * FROM findings WHERE state IN ('deferred','accepted-risk') AND review_at<=?"
                                f" ORDER BY review_at LIMIT {LIST_LIMIT}", (today,))]
    review_total = db.one("SELECT COUNT(*) FROM findings WHERE state IN ('deferred','accepted-risk') AND review_at<=?",
                          (today,))[0]
    mit_due = [{"mitigation_id": r["id"], "title": r["title"], "review_at": r["review_at"]}
               for r in db.q("SELECT * FROM mitigations WHERE active=1 AND review_at IS NOT NULL AND review_at<=?", (today,))]
    esc = [dict(r) for r in db.q(f"SELECT * FROM escalations WHERE state='open' ORDER BY id DESC LIMIT {LIST_LIMIT}")]
    esc_total = db.one("SELECT COUNT(*) FROM escalations WHERE state='open'")[0]
    listed = units[:limit] if limit and limit > 0 else units  # limit <= 0: every unit
    # every list cut below its total says so here: {"listed": n, "total": N, "more": how to get the rest}
    truncated = {}
    if len(listed) < len(units):
        truncated["needs_decision"] = {"listed": len(listed), "total": len(units),
                                       "more": "GET /api/v1/briefing?limit=N (limit=0: all units)"}
    if esc_total > len(esc):
        truncated["escalations"] = {"listed": len(esc), "total": esc_total, "more": "GET /api/v1/escalations"}
    if review_total > len(review_due):
        truncated["review_due"] = {"listed": len(review_due), "total": review_total,
                                   "more": "GET /api/v1/findings?state=deferred,accepted-risk"}
    if changes_total > len(changes):
        truncated["state_changes"] = {"listed": len(changes), "total": changes_total,
                                      "more": "GET /api/v1/changes?since=<cursor.since>"}
    from . import attack_paths
    paths = attack_paths.find(db)
    if len(paths) > PATHS_LISTED:
        truncated["attack_paths"] = {"listed": PATHS_LISTED, "total": len(paths), "more": "GET /api/v1/attack-paths"}
    big = [u["unit"] for u in listed if u["finding_ids_truncated"]]
    misses = db.one("SELECT COUNT(*) FROM findings WHERE miss=1")[0]
    cov = coverage(db)
    cov_summary = {k: (len(v) if isinstance(v, (list, dict)) else v) for k, v in cov.items()}
    last_cycle = db.one("SELECT * FROM cycles ORDER BY id DESC LIMIT 1")
    hints = []
    if paths and paths[0]["priority"] == "P1":
        hints.append(f"{sum(1 for p in paths if p['priority'] == 'P1')} P1 attack path(s): a remote entry on an "
                     "internet-facing host (with a local escalation to root, a KEV entry, or a fresh one). Fix or "
                     "mitigate their fix_units first; patch in hours, not days")
    if needs:
        hints.append("triage needs_decision units: POST /api/v1/findings/{id}/triage with rationale.checks")
    if big:
        hints.append(f"{len(big)} unit(s) list only part of their finding_ids (finding_ids_truncated): move a whole unit "
                     "with POST /api/v1/findings/transition {\"unit\": <unit>, ...}, or list it with "
                     "GET /api/v1/briefing/unit?unit=<unit>")
    if truncated:
        hints.append("some lists are cut: see 'truncated' for the totals and how to get the rest")
    if review_due:
        hints.append("review_due findings passed their review date: re-triage or extend with a reason")
    if cov_summary["stale_inventory"] or cov_summary["never_inventoried"] or cov_summary["collect_errors"]:
        hints.append("coverage gaps: refresh inventory (fleetvuln collect / push collector) before trusting 'clear'")
    drift = cfgmod.policy_drift(db)
    return {
        "generated_at": now(),
        "cursor": {"since": since, "until": until, "next": until},
        "last_cycle": dict(last_cycle) if last_cycle else None,
        "summary": {"open_by_priority": counts, "by_state": states, "new_findings_since_cursor": new_since,
                    # decisions, not rows: one kernel upgrade with thousands of CVEs is one decision
                    "needs_decision": unit_totals["units"], "needs_decision_by_priority": unit_totals["units_by_priority"],
                    "needs_decision_findings": len(needs), "open_escalations": esc_total, "review_due": review_total,
                    "misses_recorded": misses, "hosts": db.one("SELECT COUNT(*) FROM hosts")[0],
                    "attack_paths": len(paths),
                    "attack_paths_by_priority": {k: sum(1 for p in paths if p["priority"] == k) for k in ("P1", "P2", "P3")
                                                 if any(p["priority"] == k for p in paths)}},
        "attack_paths": paths[:PATHS_LISTED],
        "needs_decision": listed,
        "truncated": truncated,
        "state_changes": changes,
        "review_due": review_due,
        "mitigations_review_due": mit_due,
        "escalations": esc,
        "coverage_gaps": cov_summary,
        "feed_health": feed_health(db),
        "policy_drift": drift,
        "hints": hints,
    }


COMPACT_UNIT_KEYS = ("unit", "priority", "action", "target", "to", "vuln_count", "finding_count", "kev", "max_severity")


def compact(b: dict) -> dict:
    """The briefing without per-item detail: counts, health, and one line per decision unit.  For agents and
    dashboards that need the state of the fleet, not every finding id (the full briefing can run to 100 KB)."""
    return {
        "generated_at": b["generated_at"], "cursor": b["cursor"],
        "last_cycle": {k: b["last_cycle"].get(k) for k in ("id", "status", "started_at", "finished_at")}
        if b.get("last_cycle") else None,
        "summary": b["summary"],
        "attack_paths": [{k: p.get(k) for k in ("host", "kind", "priority", "exposure", "story", "fresh", "kev")}
                         for p in b.get("attack_paths", [])],
        "needs_decision": [dict({k: u.get(k) for k in COMPACT_UNIT_KEYS}, host_count=len(u.get("hosts") or []))
                           for u in b["needs_decision"]],
        "state_changes": len(b["state_changes"]) if isinstance(b["state_changes"], list) else b["state_changes"],
        "review_due": len(b["review_due"]), "mitigations_review_due": len(b["mitigations_review_due"]),
        "escalations": len(b["escalations"]), "truncated": b.get("truncated", {}),
        "coverage_gaps": {k: v for k, v in b["coverage_gaps"].items() if v},
        "feed_health": b["feed_health"], "policy_drift": b["policy_drift"], "hints": b["hints"],
        "compact": True,
    }
