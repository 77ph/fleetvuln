"""Human policy, applied mechanically (R-TRI-3, R-CFG-4).

The AI never decides what is "significant enough": thresholds, priorities,
watchlists and escalation rules are configuration owned by the human.  The
effective policy for a host is ``defaults`` <- every matching ``groups`` entry
(in order) <- ``hosts[<id>]``.

Conditions (used by ``priority_rules`` and ``escalate``) are dicts whose keys
must *all* hold:

  kev: true|false               min_severity: low|medium|high|critical
  verdict: str | [str]          labels: {key: value | [values]}
  groups: [str] (any)           component_class: str | [str]
  min_epss: 0.0-1.0             eol: true|false
  watched: true|false           hosts: [host ids]
  exploit: weaponized|public|scanner|poc -- public attack code of at least this strength exists (feeds/exploits.py:
      a Metasploit exploit module > a published exploit > a scanner template or attack tool > a claimed PoC)
  ruled_out_by_config: true|false -- the host's own configuration rules the flaw out: the optional module it is in
      is not enabled (feature-off) or the kernel module cannot be loaded (module-not-loadable)
  malicious: true|false -- the package itself is malware (OpenSSF malicious-packages, OSV ids MAL-*): its code ran
      when it was installed, so reachability does not apply
  reach: state | [states] -- reachable | unverified | conditional | unreachable | not-exposed (exposure.reach_state,
      docs/reachability.md); 'reachable: true' is reach in [reachable, unverified]
  reachable: true|false -- reachable from the internet: the host's exposure is internet (its label, else what its
      listeners show), the flaw is network-exploitable or unscored, and the component listens on a public address
      or is reached through the host's public listeners (exposure.reachable)
  min_distro_priority / max_distro_priority: low|medium|high|critical -- the host's distribution's own
      rating (Ubuntu priority, Debian urgency, Red Hat impact); never holds when the distribution has not rated it
"""
from __future__ import annotations

import copy
import re
from typing import Any, Optional

from .cvss import sev_rank
from .db import Database, loads

DEFAULT_POLICY: dict = {
    "defaults": {
        "min_severity": "medium",            # below this -> priority 'below-threshold' (still recorded)
        "unknown_severity_as": "medium",     # no CVSS anywhere yet: do not hide it
        "stale_inventory_days": 7,
        "unanalyzed_window_days": 90,
        "review_days": {"deferred": 30, "accepted-risk": 90},
        "auto_close_remediated": True,
        "include_possibly_affected": True,
        "distro_negligible_cap": "low",      # Debian 'unimportant' / Ubuntu 'negligible' -> effective severity cap (null: off)
        "distro_no_dsa_cap": "medium",       # no fix planned by the distribution: Debian no-dsa / ignored / postponed,
                                             # Red Hat will-not-fix / fix-deferred -> effective severity cap (null: off)
        "vendor_low_impact_cap": "low",      # the vendor rates the issue Low (Red Hat VEX impact) -> cap (null: off)
        "unbounded_match_cap": "low",        # matched only by a CPE without any version bounds ... (null: off)
        "unbounded_match_min_age_years": 5,  # ... on a vulnerability published more than N years ago
        "kernel_subsystem_absent_cap": "low",  # kernel flaw in a subsystem newer than the running kernel (null: off)
        "module_not_loadable_cap": "low",    # kernel flaw in a protocol module the host blocks or lacks (null: off)
        "feature_off_cap": "low",            # flaw only in optional modules not enabled in the configuration (null: off)
        "distro_rating_max_steps": 1,        # effective severity at most N steps above the distribution's own rating
                                             # (Ubuntu priority, Debian urgency, Red Hat impact); KEV and watched
                                             # findings are exempt (null: off)
        "priority_rules": [
            # known exploited, but this host's configuration provably rules it out: kept visible, not an incident
            # a malicious package (typosquat, hijacked release, backdoor): its code ran at install time, so this is a
            # possible compromise of the host, whatever its exposure
            {"if": {"malicious": True, "verdict": ["affected", "possibly-affected"]}, "priority": "P1"},
            {"if": {"kev": True, "ruled_out_by_config": True}, "priority": "P2"},
            # known exploited, but the host's collected facts show no path from the internet to it (a client or
            # tool package, a PHP branch nginx never reaches, nothing listening publicly): kept visible, P2
            {"if": {"kev": True, "reach": "unreachable"}, "priority": "P2"},
            {"if": {"kev": True, "verdict": ["affected", "possibly-affected"]}, "priority": "P1"},
            {"if": {"min_severity": "critical", "reachable": True}, "priority": "P1"},
            {"if": {"min_severity": "high", "reachable": True, "exploit": "public", "verdict": "affected"},
             "priority": "P1"},
            {"if": {"min_severity": "critical"}, "priority": "P2"},
            {"if": {"min_severity": "high", "reachable": True}, "priority": "P2"},
            {"if": {"watched": True}, "priority": "P2"},
            {"if": {"min_severity": "high"}, "priority": "P3"},
            {"if": {}, "priority": "P4"},
        ],
        "escalate_attack_paths": "P1",       # raise one escalation per host with an attack path of this priority
                                             # or more urgent (P1, P2, P3; null: off); cleared when the path is gone
        "escalate": [
            {"name": "malicious-package", "if": {"malicious": True, "verdict": ["affected", "possibly-affected"]}},
            {"name": "known-exploited", "if": {"kev": True, "verdict": "affected", "ruled_out_by_config": False,
                                               "reach": ["reachable", "unverified", "conditional", "not-exposed"]}},
            {"name": "critical-internet", "if": {"min_severity": "critical", "verdict": "affected",
                                                 "reachable": True}},
        ],
        "watch": {"components": [], "vulns": []},
    },
    "groups": {},
    "hosts": {},
}


def deep_merge(a: dict, b: dict) -> dict:
    out = copy.deepcopy(a)
    for k, v in (b or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict) and k not in ("labels",):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def load_policy(db: Database) -> dict:
    p = db.get_config("policy")
    if p is None:
        return copy.deepcopy(DEFAULT_POLICY)
    return deep_merge(DEFAULT_POLICY, p)


def host_matches(match: dict, host) -> bool:
    labels = loads(host["labels"], {}) or {}
    groups = loads(host["groups_"], []) or []
    if "hosts" in match and host["id"] not in match["hosts"]:
        return False
    if "groups" in match and not set(match["groups"]) & set(groups):
        return False
    for k, v in (match.get("labels") or {}).items():
        vals = v if isinstance(v, list) else [v]
        if labels.get(k) not in vals:
            return False
    if "os_id" in match and host["os_id"] not in (match["os_id"] if isinstance(match["os_id"], list) else [match["os_id"]]):
        return False
    if "eol" in match and bool(host["eol"]) != bool(match["eol"]):
        return False
    return True


def effective_for_host(policy: dict, host) -> dict:
    eff = copy.deepcopy(policy["defaults"])
    for name, g in (policy.get("groups") or {}).items():
        if host_matches(g.get("match") or {"groups": [name]}, host):
            eff = deep_merge(eff, g.get("overrides") or {})
    hp = (policy.get("hosts") or {}).get(host["id"])
    if hp:
        eff = deep_merge(eff, hp)
    return eff


def is_watched(eff: dict, comp, vuln_id: str) -> bool:
    w = eff.get("watch") or {}
    if vuln_id in (w.get("vulns") or []):
        return True
    names = {comp["name"], comp["upstream"] or "", comp["source_name"] or ""} if comp is not None else set()
    return bool(names & set(w.get("components") or []))


def cond_holds(cond: dict, ctx: dict) -> bool:
    for k, v in (cond or {}).items():
        if k == "kev":
            if bool(ctx["kev"]) != bool(v):
                return False
        elif k == "malicious":
            if bool(ctx.get("malicious")) != bool(v):
                return False
        elif k == "min_severity":
            if sev_rank(ctx["severity"]) < sev_rank(v):
                return False
        elif k == "verdict":
            if ctx["verdict"] not in (v if isinstance(v, list) else [v]):
                return False
        elif k == "labels":
            for lk, lv in v.items():
                if ctx["labels"].get(lk) not in (lv if isinstance(lv, list) else [lv]):
                    return False
        elif k == "groups":
            if not set(v) & set(ctx["groups"]):
                return False
        elif k == "hosts":
            if ctx["host_id"] not in v:
                return False
        elif k == "component_class":
            if ctx["component_class"] not in (v if isinstance(v, list) else [v]):
                return False
        elif k == "min_epss":
            if (ctx.get("epss") or 0) < float(v):
                return False
        elif k == "eol":
            if bool(ctx.get("eol")) != bool(v):
                return False
        elif k == "watched":
            if bool(ctx.get("watched")) != bool(v):
                return False
        elif k == "exploit":
            from .feeds.exploits import RANK
            have = ctx.get("exploit")
            if have not in RANK or v not in RANK or RANK[have] > RANK[v]:
                return False
        elif k == "ruled_out_by_config":
            if (ctx.get("weak_evidence") in CONFIG_RULED_OUT) != bool(v):
                return False
        elif k == "reach":
            if ctx["reachable"]()[2] not in (v if isinstance(v, list) else [v]):
                return False
        elif k == "reachable":
            if bool(ctx["reachable"]()[0]) != bool(v):
                return False
        elif k in ("min_distro_priority", "max_distro_priority"):
            dp = ctx.get("distro_priority")
            if dp is None:  # the distribution has not rated it: the condition does not hold
                return False
            if (k == "min_distro_priority" and sev_rank(dp) < sev_rank(v)) or \
                    (k == "max_distro_priority" and sev_rank(dp) > sev_rank(v)):
                return False
        else:
            return False  # unknown keys never match: fail closed, visible in policy check
    return True


# the distribution's own rating, on the severity scale (Ubuntu priority, Debian urgency, Red Hat impact)
DISTRO_RATING_SEVERITY = {"negligible": "low", "unimportant": "low", "low": "low", "medium": "medium",
                          "moderate": "medium", "high": "high", "important": "high", "critical": "critical"}
# hosts whose distribution's rating is kept in vulns.distro_priority (the others come with the evaluation)
DISTRO_PRIORITY_KEY = {"ubuntu": "Ubuntu", "rhel": "Red Hat", "rocky": "Red Hat", "almalinux": "Red Hat",
                       "centos": "Red Hat", "ol": "Red Hat", "scientific": "Red Hat"}


def distro_rating_severity(host, vuln, rating: Optional[str]) -> Optional[str]:
    """The host's distribution's rating of this vulnerability, as a severity; None if it has none."""
    r = (rating or "").lower().rstrip("*").strip()
    if not r and vuln is not None:
        key = DISTRO_PRIORITY_KEY.get(host["os_id"] or "")
        r = str((loads(vuln["distro_priority"], {}) or {}).get(key) or "").lower() if key else ""
    return DISTRO_RATING_SEVERITY.get(r)


CONFIG_RULED_OUT = ("feature-off", "module-not-loadable")


def finding_context(host, comp, vuln, verdict: str, effective_severity: str, eff: dict,
                    distro_priority: Optional[str] = None, weak_evidence: Optional[str] = None) -> dict:
    sev = effective_severity
    if sev in (None, "unknown"):
        sev = eff.get("unknown_severity_as", "medium")
    return {"kev": bool(vuln["kev"]) if vuln is not None else False, "severity": sev, "verdict": verdict,
            "labels": loads(host["labels"], {}) or {}, "groups": loads(host["groups_"], []) or [],
            "host_id": host["id"], "component_class": comp["class"] if comp is not None else None,
            "epss": vuln["epss"] if vuln is not None else None, "eol": bool(host["eol"]),
            "watched": is_watched(eff, comp, vuln["id"] if vuln is not None else ""),
            "distro_priority": distro_priority, "reachable": _reachability(host, comp, vuln),
            "exploit": (vuln["exploit"] if vuln is not None and "exploit" in vuln.keys() else None),
            "weak_evidence": weak_evidence, "malicious": is_malicious(vuln)}


_MALICIOUS_SUMMARY = re.compile(r"^malicious (code|package) in ", re.I)


def is_malicious(vuln) -> bool:
    """An OpenSSF malicious-packages record (OSV MAL-*, also when keyed by an alias): malware, not a flaw."""
    if vuln is None:
        return False
    if str(vuln["id"]).startswith("MAL-") or _MALICIOUS_SUMMARY.match(vuln["summary"] or ""):
        return True
    return '"MAL-' in (vuln["sources"] or "") if "sources" in vuln.keys() else False


def _reachability(host, comp, vuln):
    """Computed on first use (a rule asks for it, or the explanation records it), then kept."""
    memo: list = []

    def get() -> tuple:
        """(counts as reachable, why, state)"""
        if not memo:
            from .exposure import COUNTS_AS_REACHABLE, reach_state
            state, why = reach_state(host, comp, vuln)
            memo.append((state in COUNTS_AS_REACHABLE, why, state))
        return memo[0]
    return get


def priority(eff: dict, ctx: dict) -> str:
    if not ctx["watched"] and not ctx["kev"] and not ctx.get("malicious") and sev_rank(ctx["severity"]) < sev_rank(eff.get("min_severity", "medium")):
        return "below-threshold"
    if ctx["verdict"] == "possibly-affected" and not eff.get("include_possibly_affected", True):
        return "below-threshold"
    for rule in eff.get("priority_rules") or []:
        if cond_holds(rule.get("if") or {}, ctx):
            return rule.get("priority", "P4")
    return "P4"


def escalation_rules(eff: dict, ctx: dict) -> list[str]:
    return [r.get("name", f"rule{i}") for i, r in enumerate(eff.get("escalate") or []) if cond_holds(r.get("if") or {}, ctx)]


def validate_policy(p: dict) -> list[str]:
    """Return a list of problems (empty == valid)."""
    errs = []
    known = {"kev", "min_severity", "verdict", "labels", "groups", "hosts", "component_class", "min_epss", "eol", "watched",
             "min_distro_priority", "max_distro_priority", "reachable",
             "exploit", "ruled_out_by_config", "reach", "malicious"}
    sev = {"low", "medium", "high", "critical", "none", "unknown"}
    if not isinstance(p, dict):
        return ["policy must be an object"]
    for section in ("defaults",):
        if section in p and not isinstance(p[section], dict):
            errs.append(f"{section} must be an object")

    def check_block(where: str, blk: dict):
        if "min_severity" in blk and blk["min_severity"] not in sev:
            errs.append(f"{where}.min_severity: invalid '{blk['min_severity']}'")
        steps = blk.get("distro_rating_max_steps")
        if steps is not None and (isinstance(steps, bool) or not isinstance(steps, int) or not 0 <= steps <= 3):
            errs.append(f"{where}.distro_rating_max_steps: an integer 0-3, or null")
        if blk.get("escalate_attack_paths") not in (None, "P1", "P2", "P3"):
            errs.append(f"{where}.escalate_attack_paths: P1, P2, P3 or null")
        for listname in ("priority_rules", "escalate"):
            for i, r in enumerate(blk.get(listname) or []):
                for k in (r.get("if") or {}):
                    if k not in known:
                        errs.append(f"{where}.{listname}[{i}]: unknown condition '{k}'")
                rv = (r.get("if") or {}).get("reach")
                if rv is not None and not set(rv if isinstance(rv, list) else [rv]) <= set(
                        ("reachable", "unverified", "conditional", "unreachable", "not-exposed")):
                    errs.append(f"{where}.{listname}[{i}]: reach must be reachable|unverified|conditional|"
                                "unreachable|not-exposed")
                if "exploit" in (r.get("if") or {}) and (r.get("if") or {})["exploit"] not in \
                        ("weaponized", "public", "scanner", "poc"):
                    errs.append(f"{where}.{listname}[{i}]: exploit must be weaponized|public|scanner|poc")
                for k in ("min_distro_priority", "max_distro_priority"):
                    if k in (r.get("if") or {}) and (r.get("if") or {})[k] not in ("low", "medium", "high", "critical"):
                        errs.append(f"{where}.{listname}[{i}]: {k} must be low|medium|high|critical")
                if listname == "priority_rules" and r.get("priority") not in ("P1", "P2", "P3", "P4"):
                    errs.append(f"{where}.{listname}[{i}]: priority must be P1..P4")

    check_block("defaults", p.get("defaults") or {})
    for g, blk in (p.get("groups") or {}).items():
        check_block(f"groups.{g}.overrides", blk.get("overrides") or {})
    for h, blk in (p.get("hosts") or {}).items():
        check_block(f"hosts.{h}", blk or {})
    return errs
