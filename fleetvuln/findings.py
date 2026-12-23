"""Findings lifecycle, triage, mitigations and escalations (R-TRI-*, R-CORR-7).

States::

    new -> triaged -> action-decided -> mitigated -> remediated -> closed
      \\-> accepted-risk (reason + review date)    \\-> deferred (reason + review date)

* ``mitigated`` is the *interim* phase: a stop-gap is in place, full
  remediation is still pending; the finding stays open (R-TRI-4).
* ``closed`` is only reachable from ``remediated``, or from ``triaged`` with
  applicability ``not-applicable`` (with a recorded rationale).
* ``reopen`` moves any finding back to ``new``; ``miss=true`` marks that the
  earlier decision was wrong and keeps the original reasoning (R-TRI-5).

Every change is written to the append-only audit trail (R-NFR-6).
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from .cvss import sev_rank
from .db import Actor, Database, SYSTEM, dumps, loads, now
from .policy import (CONFIG_RULED_OUT, distro_rating_severity, effective_for_host, escalation_rules, finding_context, host_matches,
                     is_watched, load_policy, priority)

STATES = ("new", "triaged", "action-decided", "mitigated", "remediated", "closed", "accepted-risk", "deferred")
OPEN_STATES = ("new", "triaged", "action-decided", "mitigated", "deferred", "accepted-risk")
PENDING_STATES = ("new", "triaged", "action-decided")  # a decision is still owed
TRANSITIONS = {
    "new": {"triaged", "action-decided", "mitigated", "remediated", "accepted-risk", "deferred"},
    "triaged": {"action-decided", "mitigated", "remediated", "accepted-risk", "deferred", "closed"},
    "action-decided": {"mitigated", "remediated", "accepted-risk", "deferred", "triaged"},
    "mitigated": {"remediated", "accepted-risk", "deferred", "action-decided"},
    "remediated": {"closed"},
    "deferred": {"triaged", "action-decided", "mitigated", "remediated", "accepted-risk"},
    "accepted-risk": {"triaged", "action-decided", "mitigated", "remediated", "closed"},
    "closed": set(),
}
NEEDS_REVIEW_DATE = {"deferred", "accepted-risk"}


class LifecycleError(ValueError):
    def __init__(self, code: str, message: str, details: Any = None):
        super().__init__(message)
        self.code = code
        self.details = details


def _digest(v: Any) -> str:
    return hashlib.sha256(dumps(v).encode()).hexdigest()[:16]


def finding_dict(r) -> dict:
    d = dict(r)
    for k in ("explanation", "remediation", "mitigations", "rationale"):
        if k in d:
            d[k] = loads(d[k], None)
    d["miss"] = bool(d.get("miss"))
    return d



def _older_than_years(published: Optional[str], years: float) -> bool:
    if not published:
        return False
    try:
        d = datetime.strptime(published[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        return False
    return (datetime.now(timezone.utc) - d).days > years * 365.25

class Findings:
    def __init__(self, db: Database):
        self.db = db
        self.policy = load_policy(db)
        self._mitigations = None
        self._eff: dict = {}

    def effective(self, host) -> dict:
        """Effective policy of a host, cached per (host, labels, groups): it was recomputed per evaluation.
        Callers must treat the result as read-only."""
        key = (host["id"], host["labels"], host["groups_"], host["kind"], host["os_id"], host["eol"])
        eff = self._eff.get(key)
        if eff is None:
            if len(self._eff) > 10000:
                self._eff.clear()
            eff = self._eff[key] = effective_for_host(self.policy, host)
        return eff

    # ------------------------------------------------------------------ mitigations
    def active_mitigations(self) -> list[dict]:
        if self._mitigations is None:
            self._mitigations = [dict(r, scope=loads(r["scope"], {})) for r in
                                 self.db.q("SELECT * FROM mitigations WHERE active=1 ORDER BY id")]
        return self._mitigations

    def mitigations_for(self, host, comp_key: str, comp_name: str, vuln_id: str) -> list[dict]:
        out = []
        for m in self.active_mitigations():
            s = m["scope"]
            vulns = s.get("vulns", "*")
            if vulns != "*" and vuln_id not in vulns:
                continue
            if s.get("hosts") and host["id"] not in s["hosts"]:
                continue
            if s.get("labels") or s.get("groups"):
                if not host_matches({k: v for k, v in s.items() if k in ("labels", "groups")}, host):
                    continue
            comps = s.get("components")
            if comps and comp_key not in comps and comp_name not in comps:
                continue
            out.append(m)
        return out

    def effective_severity(self, severity: str, mits: list[dict]) -> str:
        eff = severity or "unknown"
        for m in mits:
            if m["effect"] == "not-exploitable":
                return "none"
            cap = m.get("severity_cap")
            if cap and sev_rank(eff) > sev_rank(cap):
                eff = cap
        return eff

    # ------------------------------------------------------------------ correlation results -> findings
    def apply_evaluation(self, host, comp, ev, actor: Actor = SYSTEM) -> Optional[str]:
        """Create/update a finding from an Evaluation.  Returns an event name or None."""
        old = self.db.one("SELECT * FROM findings WHERE host_id=? AND component_key=? AND vuln_id=?",
                          (host["id"], comp["key"], ev.vuln_id))
        if old is None and ev.verdict == "not-affected":
            return None  # the common case: no row, nothing to look up
        vuln = self.db.one("SELECT * FROM vulns WHERE id=?", (ev.vuln_id,))
        expl = ev.explanation()
        expl["component"] = {"key": comp["key"], "class": comp["class"], "name": comp["name"],
                             "version": comp["version"], "path": comp["path"]}
        severity = (vuln["severity"] if vuln is not None else None) or "unknown"
        mits = self.mitigations_for(host, comp["key"], comp["name"], ev.vuln_id)
        eff_sev = self.effective_severity(severity, mits)
        eff = self.effective(host)
        cap = eff.get("distro_negligible_cap")
        if cap and (ev.distro_rating or "") in ("unimportant", "negligible") and sev_rank(eff_sev) > sev_rank(cap):
            eff_sev = cap
            expl["notes"] = expl["notes"] + [f"distribution rates this '{ev.distro_rating}': effective severity capped "
                                             f"at '{cap}' by policy (distro_negligible_cap)"]
        dcap = eff.get("distro_no_dsa_cap")
        dstat = (ev.distro_note or {}).get("status")
        # Ubuntu's 'ignored' also means "superseded" (an older HWE kernel) or "unmaintained upstream": there the
        # remedy is to move to another package, so it is explained but not capped (Debian's means "minor issue")
        uncapped = dstat == "ignored" and (ev.distro_note or {}).get("source") == "ubuntu-vex"
        if dcap and dstat in ("no-dsa", "ignored", "postponed", "will-not-fix", "fix-deferred") and not uncapped and \
                sev_rank(eff_sev) > sev_rank(dcap):
            eff_sev = dcap
            expl["notes"] = expl["notes"] + [f"distribution triage '{dstat}': effective severity capped at '{dcap}' "
                                             f"by policy (distro_no_dsa_cap)"]
        vcap = eff.get("vendor_low_impact_cap")
        if vcap and (ev.distro_note or {}).get("source") == "redhat-vex" and (ev.distro_rating or "") == "low" and \
                sev_rank(eff_sev) > sev_rank(vcap):
            eff_sev = vcap
            expl["notes"] = expl["notes"] + [f"the vendor rates this issue 'Low': effective severity capped at '{vcap}' "
                                             f"by policy (vendor_low_impact_cap)"]
        ucap, uage = eff.get("unbounded_match_cap"), eff.get("unbounded_match_min_age_years")
        if ucap and uage is not None and ev.weak_evidence == "unbounded" and vuln is not None and \
                _older_than_years(vuln["published"], float(uage)) and sev_rank(eff_sev) > sev_rank(ucap):
            eff_sev = ucap
            expl["notes"] = expl["notes"] + [
                f"matched only by an unbounded CPE (no version constraint) on a vulnerability published "
                f"{(vuln['published'] or '')[:10]}: effective severity capped at '{ucap}' by policy (unbounded_match_cap)"]
        kcap = eff.get("kernel_subsystem_absent_cap")
        if kcap and ev.weak_evidence == "subsystem-absent" and sev_rank(eff_sev) > sev_rank(kcap):
            eff_sev = kcap
            expl["notes"] = expl["notes"] + [
                f"flaw is in a kernel subsystem the running kernel predates: effective severity capped at '{kcap}' "
                f"by policy (kernel_subsystem_absent_cap)"]
        for key, weak, what in (("module_not_loadable_cap", "module-not-loadable",
                                 "flaw is in a kernel module this host cannot load"),
                                ("feature_off_cap", "feature-off", "flaw is in an optional module not enabled here")):
            wcap = eff.get(key)
            if wcap and ev.weak_evidence == weak and sev_rank(eff_sev) > sev_rank(wcap):
                eff_sev = wcap
                expl["notes"] = expl["notes"] + [f"{what}: effective severity capped at '{wcap}' by policy ({key})"]
        dsev = distro_rating_severity(host, vuln, ev.distro_rating)
        steps = eff.get("distro_rating_max_steps")
        if steps is not None and dsev and not (vuln is not None and vuln["kev"]) and \
                not is_watched(eff, comp, ev.vuln_id):
            ceiling = ["low", "medium", "high", "critical"][min(3, sev_rank(dsev) - 1 + int(steps))]
            if sev_rank(eff_sev) > sev_rank(ceiling):
                eff_sev = ceiling
                expl["notes"] = expl["notes"] + [
                    f"the distribution rates this '{dsev}': effective severity capped at '{ceiling}' "
                    f"({steps} step(s) above it) by policy (distro_rating_max_steps); KEV or the watchlist lift it"]
        ctx = finding_context(host, comp, vuln, ev.verdict, eff_sev, eff, dsev, ev.weak_evidence)
        if ev.verdict != "not-affected":
            ok, why, state = ctx["reachable"]()
            if why:  # internet-facing host: say whether this finding is reachable from there (policy 'reach')
                expl["reachability"] = {"state": state, "why": why}
                lead = {"reachable": "reachable from the internet: ",
                        "unverified": "reachable from the internet, unverified: ",
                        "conditional": "reachable from the internet only if a condition holds: "}.get(
                    state, "not reachable from the internet: ")
                expl["notes"] = expl["notes"] + [lead + why + " (reachability)"]
                if state in ("reachable", "unverified"):
                    from .exposure import version_shown
                    shown = version_shown(host, comp)
                    if shown:
                        expl["reachability"]["version_shown"] = shown
                        expl["notes"] = expl["notes"] + [shown + " (reachability)"]
        if ev.verdict != "not-affected" and ctx["kev"] and ev.weak_evidence in CONFIG_RULED_OUT:
            expl["notes"] = expl["notes"] + [
                "known exploited (KEV), but this host's configuration rules it out (" + ev.weak_evidence + "): "
                "not an incident while it stays so; enabling the feature or the module makes it one (ruled out)"]
        elif ev.verdict != "not-affected" and ctx["kev"] and ctx["reachable"]()[2] == "unreachable":
            expl["notes"] = expl["notes"] + [
                "known exploited (KEV), but the collected facts show no path from the internet to it here: not an "
                "incident while that holds; it becomes one if the component starts facing the internet (ruled out)"]
        if ev.verdict != "not-affected" and ctx.get("malicious"):
            expl["notes"] = expl["notes"] + [
                "a malicious package (OpenSSF malicious-packages): its install scripts and code ran on this host when it "
                "was installed. Treat the host as possibly compromised: remove the package, rotate the secrets the "
                "installing user could read (tokens, SSH keys, cloud credentials), and look for persistence (malicious)"]
        if ev.verdict != "not-affected" and ctx.get("exploit"):
            from .feeds.exploits import signals_for
            sig = signals_for(self.db, ev.vuln_id, 3)
            expl["notes"] = expl["notes"] + [
                f"public attack code: {ctx['exploit']} ("
                + ", ".join(f"{x['source']} {x['ref']}" for x in sig) + ") (exploit)"]
        prio = priority(eff, ctx) if ev.verdict != "not-affected" else "below-threshold"
        ts = now()
        with self.db.tx() as c:
            if old is None:
                seq = self.db.next_seq()
                cur = c.execute(
                    "INSERT INTO findings(host_id, component_key, vuln_id, verdict, strategy, explanation, fix_version,"
                    " remediation, state, severity, effective_severity, priority, mitigations, first_seen, updated_at,"
                    " verdict_changed_at, seq, created_seq) VALUES (?,?,?,?,?,?,?,?,'new',?,?,?,?,?,?,?,?,?)",
                    (host["id"], comp["key"], ev.vuln_id, ev.verdict, ev.strategy, dumps(expl), ev.fix_version,
                     dumps(ev.remediation), severity, eff_sev, prio, dumps([m["id"] for m in mits]), ts, ts, ts, seq, seq))
                fid = cur.lastrowid
                self.db.audit(actor, "finding.create", "finding", fid, None,
                              {"verdict": ev.verdict, "state": "new", "priority": prio}, reason=ev.rule)
                if mits and eff_sev == "none":
                    self._set_state(c, fid, "new", "mitigated", actor, "exposure-modifying mitigation in scope: "
                                    + ", ".join(f"#{m['id']} {m['title']}" for m in mits))
                self._maybe_escalate(c, fid, host, eff, ctx)
                return "created"
            # re-read under the write lock: a concurrent API transition may have changed the state since the
            # read above, and the decisions below must not be taken on a stale copy
            old = c.execute("SELECT * FROM findings WHERE id=?", (old["id"],)).fetchone()
            event = None
            changed = (old["verdict"] != ev.verdict or _digest(loads(old["explanation"])) != _digest(expl)
                       or old["priority"] != prio or old["effective_severity"] != eff_sev
                       or loads(old["mitigations"], []) != [m["id"] for m in mits])
            if not changed:
                if old["state"] in PENDING_STATES and escalation_rules(eff, ctx):
                    self._maybe_escalate(c, old["id"], host, eff, ctx)  # a lapsed escalation whose rule matches again
                return None
            seq = self.db.next_seq()
            c.execute("UPDATE findings SET verdict=?, strategy=?, explanation=?, fix_version=?, remediation=?, severity=?,"
                      " effective_severity=?, priority=?, mitigations=?, updated_at=?, seq=?,"
                      " verdict_changed_at=CASE WHEN verdict<>? THEN ? ELSE verdict_changed_at END WHERE id=?",
                      (ev.verdict, ev.strategy, dumps(expl), ev.fix_version, dumps(ev.remediation), severity, eff_sev,
                       prio, dumps([m["id"] for m in mits]), ts, seq, ev.verdict, ts, old["id"]))
            if old["verdict"] != ev.verdict:
                self.db.audit(actor, "finding.verdict", "finding", old["id"], {"verdict": old["verdict"]},
                              {"verdict": ev.verdict}, reason=ev.rule)
                event = "verdict-changed"
            state = old["state"]
            if ev.verdict == "not-affected" and state in OPEN_STATES:
                old_comp = (loads(old["explanation"], {}) or {}).get("component", {})
                if old_comp.get("version") != comp["version"]:
                    reason = f"re-correlation: {comp['name']} now {comp['version']} (was {old_comp.get('version')}): {ev.rule}"
                    self._set_state(c, old["id"], state, "remediated", actor, reason)
                    if eff.get("auto_close_remediated", True):
                        self._set_state(c, old["id"], "remediated", "closed", actor,
                                        "auto-close: remediation verified by re-correlation")
                    event = "remediated"
                else:
                    # nothing changed on the host: advisory data or correlation rules changed. This is not a
                    # remediation (and must not count as one); the finding no longer applies.
                    self._set_state(c, old["id"], state, "closed", actor,
                                    f"withdrawn: component unchanged ({comp['name']} {comp['version']}); advisory data "
                                    f"or correlation rules now say not affected: {ev.rule}", applicability="not-applicable")
                    event = "withdrawn"
            elif ev.verdict in ("affected", "possibly-affected") and (
                    state in ("remediated", "closed") or (state == "triaged" and old["applicability"] == "not-applicable"
                                                          and old["verdict"] == "not-affected")):
                self._reopen(c, old, actor, f"re-correlation regression: now {ev.verdict}: {ev.rule}", miss=False)
                event = "reopened"
            elif mits and eff_sev == "none" and state in ("new", "triaged", "action-decided"):
                self._set_state(c, old["id"], state, "mitigated", actor, "exposure-modifying mitigation in scope")
            elif not mits and state == "mitigated" and loads(old["mitigations"], []):
                self._set_state(c, old["id"], state, "action-decided", actor,
                                "mitigation retired or out of scope: remediation still required")
            self._maybe_escalate(c, old["id"], host, eff, ctx)
            return event or "updated"

    def component_gone(self, host, comp_key: str, actor: Actor = SYSTEM) -> int:
        n = 0
        rows = self.db.q("SELECT * FROM findings WHERE host_id=? AND component_key=? AND state IN (%s)"
                         % ",".join("?" * len(OPEN_STATES)), (host["id"], comp_key, *OPEN_STATES))
        eff = self.effective(host)
        with self.db.tx() as c:
            for f in rows:
                seq = self.db.next_seq()
                c.execute("UPDATE findings SET verdict='not-affected', updated_at=?, seq=? WHERE id=?", (now(), seq, f["id"]))
                self._set_state(c, f["id"], f["state"], "remediated", actor, f"component {comp_key} no longer present on host")
                if eff.get("auto_close_remediated", True):
                    self._set_state(c, f["id"], "remediated", "closed", actor, "auto-close: component removed")
                n += 1
        return n

    # ------------------------------------------------------------------ escalation
    # A policy escalation hands a decision to a human, so there is one per decision: per remediation unit on a
    # host (action + target, as the briefing groups them) and rule, not one per finding (#40). It is answered
    # when none of its findings waits for a decision any more, and reopened when a new one arrives.
    @staticmethod
    def _unit_of(f) -> tuple:
        from .briefing import _unit_key  # briefing imports this module
        return _unit_key(f)

    def _maybe_escalate(self, c, fid: int, host, eff: dict, ctx: dict) -> None:
        f = c.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
        if f["state"] not in PENDING_STATES:
            return
        rules = escalation_rules(eff, ctx)
        if not rules:
            return
        unit = self._unit_of(f)
        uname = "|".join("" if x is None else str(x) for x in unit)
        for rule in rules:
            if c.execute("SELECT 1 FROM escalations WHERE dedupe_key=? AND state='open'",
                         (f"finding:{fid}:{rule}",)).fetchone():
                continue  # raised per finding before this change and still open
            key = f"unit:{host['id']}|{uname}:{rule}"
            r = c.execute("SELECT * FROM escalations WHERE dedupe_key=?", (key,)).fetchone()
            if r is not None and r["state"] == "open":
                continue
            seq = self.db.next_seq()
            if r is not None:  # answered earlier; a finding of the unit waits for a decision again
                reason = (f"policy rule '{rule}' matched; reopened: {f['vuln_id']} (finding {fid}) needs a decision "
                          f"after the unit was answered ({r['clear_reason'] or ''})")[:1000]
                c.execute("UPDATE escalations SET state='open', reason=?, cleared_at=NULL, cleared_by=NULL,"
                          " clear_reason=NULL, reopens=reopens+1, seq=? WHERE id=?", (reason, seq, r["id"]))
                self.db.audit(SYSTEM, "escalation.reopen", "escalation", r["id"], {"state": "cleared"},
                              {"state": "open", "finding": fid}, reason)
                continue
            subject = f"{unit[0]} {unit[1] or f['component_key']} on {host['id']}"
            cur = c.execute("INSERT INTO escalations(finding_id, subject, reason, rule, raised_by, created_at,"
                            " dedupe_key, seq, scope) VALUES (?,?,?,?,?,?,?,?,?)",
                            (fid, subject, f"policy rule '{rule}' matched", rule, SYSTEM.name, now(), key, seq,
                             dumps({"host": host["id"], "unit": uname})))
            self.db.audit(SYSTEM, "escalation.raise", "escalation", cur.lastrowid, None,
                          {"finding": fid, "rule": rule, "unit": uname})

    def escalation_findings(self, esc, rows: Optional[list] = None) -> list:
        """The findings an escalation is about: its unit on its host, or its one finding (older escalations)."""
        scope = loads(esc["scope"], None) if "scope" in esc.keys() else None
        if not scope:
            return [r for r in (rows if rows is not None else
                                self.db.q("SELECT * FROM findings WHERE id=?", (esc["finding_id"],)))
                    if r["id"] == esc["finding_id"]]
        if rows is None:
            rows = self.db.q("SELECT * FROM findings WHERE host_id=?", (scope.get("host"),))
        return [r for r in rows if r["host_id"] == scope.get("host")
                and "|".join("" if x is None else str(x) for x in self._unit_of(r)) == scope.get("unit")]

    def _rule_holds(self, f, rule: str, cache: dict) -> bool:
        """Whether escalation rule `rule` matches finding `f` as it is stored now, under the current policy."""
        hid = f["host_id"]
        if hid not in cache:
            host = self.db.one("SELECT * FROM hosts WHERE id=?", (hid,))
            cache[hid] = (host, self.effective(host) if host is not None else None)
        host, eff = cache[hid]
        if host is None:
            return False
        comp = self.db.one("SELECT * FROM components WHERE host_id=? AND key=?", (hid, f["component_key"]))
        vuln = self.db.one("SELECT * FROM vulns WHERE id=?", (f["vuln_id"],))
        rating = (loads(f["explanation"], {}) or {}).get("distro_rating")
        ctx = finding_context(host, comp, vuln, f["verdict"], f["effective_severity"], eff,
                              distro_rating_severity(host, vuln, rating),
                              (loads(f["explanation"], {}) or {}).get("weak_evidence"))
        return rule in escalation_rules(eff, ctx)

    def answer_escalations(self, actor: Actor = SYSTEM, host_ids: Optional[set] = None) -> int:
        """Clear policy escalations none of whose findings waits for a decision; carry the decision over."""
        # attack-path escalations are kept by attack_paths.sync_escalations, which knows whether the path is gone
        open_esc = [e for e in self.db.q("SELECT * FROM escalations WHERE state='open' AND rule IS NOT NULL"
                                         " AND rule<>'attack-path'")
                    if host_ids is None or (loads(e["scope"], {}) or {}).get("host") in host_ids
                    or (not e["scope"] and e["finding_id"] is not None)]
        if not open_esc:
            return 0
        by_host: dict = {}
        cache: dict = {}
        n = 0
        for e in open_esc:
            scope = loads(e["scope"], None)
            if scope:
                h = scope.get("host")
                if h not in by_host:
                    by_host[h] = self.db.q("SELECT * FROM findings WHERE host_id=?", (h,))
                members = self.escalation_findings(e, by_host[h])
            else:
                members = self.escalation_findings(e)
                if host_ids is not None and members and members[0]["host_id"] not in host_ids:
                    continue
            pending = [m for m in members if m["state"] in PENDING_STATES]
            if pending:
                if any(self._rule_holds(m, e["rule"], cache) for m in pending):
                    continue
                # the findings still wait, but the rule that handed them to a human no longer matches any of them
                # (verdict, KEV listing, severity or the policy itself changed): the escalation lapses; it is
                # reopened if the rule matches again
                self.clear_escalation(actor, e["id"], (
                    f"rule '{e['rule']}' no longer applies to its {len(pending)} pending finding(s) "
                    f"(now: {', '.join(sorted({m['verdict'] for m in pending}))}); they stay open for triage")[:1000])
                n += 1
                continue
            if members:
                states: dict = {}
                for m in members:
                    states[m["state"]] = states.get(m["state"], 0) + 1
                last = max(members, key=lambda m: m["updated_at"] or "")
                reason = (f"answered: {len(members)} finding(s) " + ", ".join(f"{v} {k}" for k, v in sorted(states.items()))
                          + (f"; last decision: {last['state_reason']}" if last["state_reason"] else ""))[:1000]
            else:
                reason = "answered: the findings are gone (component removed or advisory withdrawn)"
            self.clear_escalation(actor, e["id"], reason)
            n += 1
        return n

    def raise_escalation(self, actor: Actor, subject: str, reason: str, finding_id: Optional[int] = None,
                         dedupe_key: Optional[str] = None) -> dict:
        key = dedupe_key or f"manual:{finding_id}:{_digest([subject, reason])}"
        with self.db.tx() as c:
            r = c.execute("SELECT * FROM escalations WHERE dedupe_key=?", (key,)).fetchone()
            if r:
                return dict(r)
            seq = self.db.next_seq()
            cur = c.execute("INSERT INTO escalations(finding_id, subject, reason, raised_by, created_at, dedupe_key, seq)"
                            " VALUES (?,?,?,?,?,?,?)", (finding_id, subject, reason, actor.name, now(), key, seq))
            self.db.audit(actor, "escalation.raise", "escalation", cur.lastrowid, None, {"subject": subject}, reason)
            return dict(c.execute("SELECT * FROM escalations WHERE id=?", (cur.lastrowid,)).fetchone())

    def clear_escalation(self, actor: Actor, eid: int, reason: str) -> dict:
        with self.db.tx() as c:
            r = c.execute("SELECT * FROM escalations WHERE id=?", (eid,)).fetchone()
            if r is None:
                raise LifecycleError("not_found", f"escalation {eid} not found")
            if r["state"] == "cleared":
                return dict(r)
            seq = self.db.next_seq()
            c.execute("UPDATE escalations SET state='cleared', cleared_at=?, cleared_by=?, clear_reason=?, seq=? WHERE id=?",
                      (now(), actor.name, reason, seq, eid))
            self.db.audit(actor, "escalation.clear", "escalation", eid, {"state": "open"}, {"state": "cleared"}, reason)
            return dict(c.execute("SELECT * FROM escalations WHERE id=?", (eid,)).fetchone())

    # ------------------------------------------------------------------ state machine
    def _set_state(self, c, fid: int, frm: str, to: str, actor: Actor, reason: str, review_at: Optional[str] = None,
                   applicability: Optional[str] = None) -> None:
        if frm == to:
            return
        seq = self.db.next_seq()
        sets, params = ["state=?", "state_reason=?", "updated_at=?", "seq=?"], [to, reason, now(), seq]
        if review_at is not None or to not in NEEDS_REVIEW_DATE:
            sets.append("review_at=?")
            params.append(review_at)
        if applicability is not None:
            sets.append("applicability=?")
            params.append(applicability)
        cur = c.execute(f"UPDATE findings SET {', '.join(sets)} WHERE id=? AND state=?", (*params, fid, frm))
        if cur.rowcount != 1:  # compare-and-set: someone else changed the state first
            raise LifecycleError("conflict", f"finding {fid} is no longer in state '{frm}'; re-read and retry",
                                 {"expected": frm})
        self.db.audit(actor, "finding.state", "finding", fid, {"state": frm}, {"state": to}, reason,
                      {"review_at": review_at} if review_at else None)

    def _reopen(self, c, old, actor: Actor, reason: str, miss: bool) -> None:
        seq = self.db.next_seq()
        c.execute("UPDATE findings SET state='new', applicability=NULL, state_reason=?, reopen_count=reopen_count+1,"
                  " miss=CASE WHEN ? THEN 1 ELSE miss END, updated_at=?, seq=? WHERE id=?",
                  (reason, 1 if miss else 0, now(), seq, old["id"]))
        self.db.audit(actor, "finding.reopen", "finding", old["id"],
                      {"state": old["state"], "applicability": old["applicability"], "rationale": loads(old["rationale"])},
                      {"state": "new", "miss": miss}, reason)

    def get(self, fid: int):
        r = self.db.one("SELECT * FROM findings WHERE id=?", (fid,))
        if r is None:
            raise LifecycleError("not_found", f"finding {fid} not found")
        return r

    def _review_date(self, state: str, review_at: Optional[str], host) -> str:
        if review_at:
            return review_at
        eff = self.effective(host)
        days = int((eff.get("review_days") or {}).get(state, 30))
        return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%d")

    def transition(self, actor: Actor, fid: int, to: str, reason: str, review_at: Optional[str] = None,
                   force: bool = False, answer: bool = True) -> dict:
        """``answer=False``: the caller answers escalations once after a batch (bulk transitions)."""
        if to not in STATES:
            raise LifecycleError("invalid_state", f"unknown state '{to}'", {"allowed": STATES})
        if not reason or not reason.strip():
            raise LifecycleError("reason_required", "a reason is required for every state change")
        f = self.get(fid)
        if f["state"] == to:
            return finding_dict(f)  # idempotent
        allowed = TRANSITIONS[f["state"]]
        if to not in allowed and not (force and "admin" in actor.scopes):
            raise LifecycleError("invalid_transition", f"{f['state']} -> {to} is not allowed",
                                 {"from": f["state"], "allowed": sorted(allowed),
                                  "hint": ("to undo a decision use reopen (back to new; miss=true if it was wrong); "
                                           if to == "new" else "")
                                  + "humans with admin scope may pass force=true (audited)"})
        if to == "closed" and f["state"] == "triaged" and f["applicability"] != "not-applicable" and not force:
            raise LifecycleError("invalid_transition", "only not-applicable or remediated findings can be closed",
                                 {"applicability": f["applicability"]})
        if to == "closed" and f["state"] == "accepted-risk" and actor.kind != "human" and not force:
            raise LifecycleError("human_required", "closing an accepted risk is a human decision")
        if to == "accepted-risk" and actor.kind == "ai" and not self._ai_may_accept(f):
            raise LifecycleError("human_required", "policy does not allow the agent to accept risk for this priority",
                                 {"priority": f["priority"]})
        host = self.db.one("SELECT * FROM hosts WHERE id=?", (f["host_id"],))
        ra = self._review_date(to, review_at, host) if to in NEEDS_REVIEW_DATE else None
        with self.db.tx() as c:
            cur_state = c.execute("SELECT state FROM findings WHERE id=?", (fid,)).fetchone()["state"]
            if cur_state != f["state"]:
                raise LifecycleError("conflict", f"finding {fid} changed to '{cur_state}' meanwhile; re-read and retry",
                                     {"expected": f["state"], "actual": cur_state})
            self._set_state(c, fid, f["state"], to, actor, reason + (" [forced]" if force and to not in allowed else ""), ra)
        if answer:
            self.answer_escalations(actor, {f["host_id"]})
        return finding_dict(self.get(fid))

    def _ai_may_accept(self, f) -> bool:
        allowed = self.policy["defaults"].get("ai_may_accept_risk_priorities", ["below-threshold", "P4"])
        return f["priority"] in allowed

    def triage(self, actor: Actor, fid: int, applicability: str, rationale: dict, next_state: Optional[str] = None,
               reason: Optional[str] = None) -> dict:
        """Record first-pass triage with a structured rationale (R-TRI-2).

        ``rationale`` = {"checks": [{"check": str, "result": str, "evidence": str}, ...], "conclusion": str}
        A 'not-applicable' decision must list what was actually examined.
        """
        if applicability not in ("applicable", "not-applicable"):
            raise LifecycleError("invalid_applicability", "applicability must be 'applicable' or 'not-applicable'")
        checks = (rationale or {}).get("checks") or []
        if not isinstance(checks, list) or not all(isinstance(x, dict) and x.get("check") and "result" in x for x in checks):
            raise LifecycleError("invalid_rationale", "rationale.checks must be a list of {check, result, evidence}")
        if applicability == "not-applicable" and not checks:
            raise LifecycleError("rationale_required",
                                 "a not-applicable verdict must show what was examined (rationale.checks is empty)")
        if not (rationale or {}).get("conclusion"):
            raise LifecycleError("rationale_required", "rationale.conclusion is required")
        f = self.get(fid)
        same = (f["applicability"] == applicability and loads(f["rationale"]) == rationale
                and (next_state is None or f["state"] == next_state))
        if same:
            return finding_dict(f)
        with self.db.tx() as c:
            seq = self.db.next_seq()
            c.execute("UPDATE findings SET applicability=?, rationale=?, updated_at=?, seq=? WHERE id=?",
                      (applicability, dumps(rationale), now(), seq, fid))
            self.db.audit(actor, "finding.triage", "finding", fid,
                          {"applicability": f["applicability"], "rationale": loads(f["rationale"])},
                          {"applicability": applicability, "rationale": rationale}, reason or rationale.get("conclusion"))
            target = next_state or ("triaged" if f["state"] in ("new", "deferred") else f["state"])
            if target != f["state"]:
                if target not in TRANSITIONS[f["state"]]:
                    raise LifecycleError("invalid_transition", f"{f['state']} -> {target} is not allowed")
                host = self.db.one("SELECT * FROM hosts WHERE id=?", (f["host_id"],))
                ra = self._review_date(target, None, host) if target in NEEDS_REVIEW_DATE else None
                self._set_state(c, fid, f["state"], target, actor, reason or rationale["conclusion"], ra)
        self.answer_escalations(actor, {f["host_id"]})
        return finding_dict(self.get(fid))

    def reopen(self, actor: Actor, fid: int, reason: str, miss: bool = False) -> dict:
        if not reason:
            raise LifecycleError("reason_required", "a reason is required to reopen")
        f = self.get(fid)
        if f["state"] == "new" and (not miss or f["miss"]):
            return finding_dict(f)
        with self.db.tx() as c:
            self._reopen(c, f, actor, reason, miss)
        return finding_dict(self.get(fid))

    # ------------------------------------------------------------------ mitigations
    def add_mitigation(self, actor: Actor, title: str, kind: str, rationale: str, scope: dict, effect: str,
                       severity_cap: Optional[str] = None, review_at: Optional[str] = None) -> dict:
        if effect not in ("not-exploitable", "reduced"):
            raise LifecycleError("invalid_effect", "effect must be 'not-exploitable' or 'reduced'")
        if effect == "reduced" and severity_cap not in ("low", "medium", "high"):
            raise LifecycleError("invalid_effect", "effect 'reduced' needs severity_cap low|medium|high")
        if not rationale:
            raise LifecycleError("rationale_required", "a mitigation must carry its rationale")
        if not scope or not (scope.get("vulns") or scope.get("components")):
            raise LifecycleError("invalid_scope", "scope must name vulns (list or '*') and/or components")
        if scope.get("vulns") == "*" and not (scope.get("hosts") or scope.get("labels") or scope.get("components")):
            raise LifecycleError("invalid_scope", "a wildcard mitigation must be limited to hosts, labels or components")
        with self.db.tx() as c:
            seq = self.db.next_seq()
            cur = c.execute("INSERT INTO mitigations(title, kind, rationale, scope, effect, severity_cap, review_at,"
                            " created_by, created_at, seq) VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (title, kind, rationale, dumps(scope), effect, severity_cap, review_at, actor.name, now(), seq))
            mid = cur.lastrowid
            self.db.audit(actor, "mitigation.create", "mitigation", mid, None,
                          {"title": title, "scope": scope, "effect": effect, "severity_cap": severity_cap}, rationale)
        self._mitigations = None
        self.reapply_mitigations(actor)
        return dict(self.db.one("SELECT * FROM mitigations WHERE id=?", (mid,)))

    def retire_mitigation(self, actor: Actor, mid: int, reason: str) -> dict:
        with self.db.tx() as c:
            r = c.execute("SELECT * FROM mitigations WHERE id=?", (mid,)).fetchone()
            if r is None:
                raise LifecycleError("not_found", f"mitigation {mid} not found")
            if r["active"]:
                seq = self.db.next_seq()
                c.execute("UPDATE mitigations SET active=0, retired_at=?, retired_reason=?, seq=? WHERE id=?",
                          (now(), reason, seq, mid))
                self.db.audit(actor, "mitigation.retire", "mitigation", mid, {"active": True}, {"active": False}, reason)
        self._mitigations = None
        self.reapply_mitigations(actor)
        return dict(self.db.one("SELECT * FROM mitigations WHERE id=?", (mid,)))

    def reapply_mitigations(self, actor: Actor = SYSTEM) -> int:
        """Recompute effective severity / priority / mitigation state of open findings."""
        from .correlate.engine import Evaluation
        n = 0
        rows = self.db.q("SELECT f.*, c.id AS cid FROM findings f LEFT JOIN components c ON c.host_id=f.host_id"
                         " AND c.key=f.component_key WHERE f.state IN (%s)" % ",".join("?" * len(OPEN_STATES)), OPEN_STATES)
        hosts = {h["id"]: h for h in self.db.q("SELECT * FROM hosts")}
        for f in rows:
            if f["cid"] is None:
                continue
            host = hosts.get(f["host_id"])
            comp = self.db.one("SELECT * FROM components WHERE id=?", (f["cid"],))
            expl = loads(f["explanation"], {})
            notes = [n for n in expl.get("notes", []) if "distro_negligible_cap" not in n and "unbounded_match_cap" not in n
                     and "kernel_subsystem_absent_cap" not in n and "module_not_loadable_cap" not in n
                     and "feature_off_cap" not in n and "distro_no_dsa_cap" not in n
                     and "vendor_low_impact_cap" not in n and "distro_rating_max_steps" not in n
                     and not n.endswith("(reachability)") and not n.endswith("(exploit)")
                     and not n.endswith("(ruled out)") and not n.endswith("(malicious)")]
            ev = Evaluation(f["vuln_id"], f["verdict"], f["strategy"], expl.get("confidence", "high"), expl.get("rule", ""),
                            expl.get("checks", []), expl.get("evidence", []), notes, f["fix_version"],
                            loads(f["remediation"]), expl.get("basis_verdict"), expl.get("distro_rating"),
                            expl.get("weak_evidence"), expl.get("distro_note"))
            if self.apply_evaluation(host, comp, ev, actor):
                n += 1
        self.answer_escalations(actor)  # a mitigation may have answered a whole unit
        return n
