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
from fnmatch import fnmatchcase
from datetime import datetime, timezone
from typing import Optional

from .cvss import sev_rank
from .db import SYSTEM, Database, dumps, loads, now as now_ts, parse_ts
from .exposure import effective_exposure, reachable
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
    client = any(fnmatchcase((row["comp_name"] or "").lower(), w) for w in DATA.get("not_services") or [])
    if is_entry_vector(m) and row["comp_class"] == "exposure":
        from .noauth import services
        if (services().get(row["comp_name"]) or {}).get("entry") is False:
            return None   # a weakness that needs another flaw first (a writable PHP directory), not a way in
        return "entry", "open without authentication"   # noauth.py: the service itself is the way in
    if is_entry_vector(m) and not client and _matches(names, DATA["network_services"]):
        from .exposure import client_side
        if client_side(names, row["summary"]):
            return None   # a client flaw matched on the server's package: the listening service does not run it
        return "entry", "cvss"
    kernel = row["comp_class"] == "kernel"
    if kernel or _matches(names, DATA["privilege_boundaries"]):
        if is_escalation_vector(m):
            return "escalation", "cvss"
        if kernel and not m and _UNSCORED_KERNEL.search(row["summary"] or ""):
            return "escalation", "description (no CVSS yet)"
    return None


# What a foothold gets without a CVE (collector U records): words that make the entry's user root, and words that
# reach beyond the host. Each with how.
MISCONFIG = {
    "root": "the service runs as root: whoever takes it over is root",
    "group-docker": "its user is in group docker: a privileged container that mounts the host's filesystem is root",
    "docker-socket": "its user can write the Docker socket: a privileged container that mounts the host is root",
    "podman-socket": "its user can write the Podman socket: a privileged container that mounts the host is root",
    "containerd-socket": "its user can write the containerd socket: a privileged container is root",
    "group-lxd": "its user is in group lxd: a privileged container that mounts the host is root",
    "group-disk": "its user is in group disk: it reads and writes the filesystems' raw devices, which is root",
    "sudo-nopasswd": "its user may run sudo without a password (sudoers NOPASSWD): root, or the commands it allows",
    "writable-root-cron": "its user can change a program or script root's cron runs (or the cron file itself): root at "
                          "the next run",
    "writable-root-unit": "its user can change a program an enabled systemd unit starts as root (or the unit file): "
                          "root at the next start",
    "writable-auth-files": "its user can change /etc/passwd, /etc/shadow or sudoers: root",
    "cap-escalation": "its user can run an interpreter or shell escape that carries a capability such as cap_setuid: "
                      "root",
}
# Escalation candidates: what a local user commonly turns into root, but not proven from here. Listed with the path,
# they do not make it remote-to-root.
CANDIDATES = {
    "writable-root-path": "its user can write a directory in root's PATH: a command root runs by name may be replaced",
    "suid-unpackaged": "setuid-root programs that no package installed (not reviewed by a distribution)",
    "file-capabilities": "programs with capabilities that can make root (cap_setuid, cap_dac_override and the like)",
    "nfs-no-root-squash": "an NFS export with no_root_squash: root on a client is root on its files",
}
PIVOTS = {
    "aws-credentials": "AWS credentials in its home (~/.aws/credentials)",
    "gcloud-credentials": "Google Cloud credentials in its home (~/.config/gcloud)",
    "azure-credentials": "Azure tokens in its home (~/.azure)",
    "kubeconfig": "a Kubernetes cluster's credentials in its home (~/.kube/config)",
    "ssh-private-key": "an SSH private key in its home: logins to other hosts",
    "database-credentials": "database passwords in its home (~/.pgpass, ~/.my.cnf)",
    "registry-credentials": "container registry credentials in its home (~/.docker/config.json)",
    "app-config-credentials": ("an application's configuration with credentials that its user can read (wp-config.php, "
                               ".env, database.yml, appsettings.json and the like): the database and the services it "
                               "names"),
    "unit-environment-secrets": ("secrets in a systemd unit's Environment= or EnvironmentFile= that its user can read: "
                                 "the services they unlock"),
}
CLOUD_PIVOT = "a cloud VM: its metadata service hands any process on it the credentials of the VM's role"


EGRESS_WORDS = ("egress-filtered", "egress-web-only", "metadata-blocked")


def outbound(db: Database, host, entries: list) -> dict:
    """What the host firewall's OUTPUT chain leaves the entry users (inventory adds the words from it): 'egress'
    filtered, web-only or '' (open or not known), and whether the metadata service is blocked for all of them."""
    f = loads(host["facts"], {}) or {}
    known = ((f.get("exposure") or {}).get("users") or {}) if isinstance(f.get("exposure"), dict) else {}
    users = set()
    for e in entries:
        comp = db.one("SELECT * FROM components WHERE host_id=? AND key=?", (host["id"], e["component_key"]))
        users |= _entry_users(host, comp)
    words = [set((known.get(u) or {}).get("what") or []) for u in sorted(users) if u in known]
    if not words:
        return {"egress": "", "metadata_blocked": False, "users": []}
    egress = ("filtered" if all("egress-filtered" in w for w in words) else
              "web-only" if all(w & {"egress-filtered", "egress-web-only"} for w in words) else "")
    return {"egress": egress, "metadata_blocked": all("metadata-blocked" in w for w in words),
            "users": sorted(u for u in users if u in known)}


def candidates(db: Database, host, entries: list) -> list:
    """Escalation candidates for a host's entries: the entry users' own (U records) and the host's (fact privesc)."""
    f = loads(host["facts"], {}) or {}
    known = ((f.get("exposure") or {}).get("users") or {}) if isinstance(f.get("exposure"), dict) else {}
    out, seen = [], set()
    for e in entries:
        comp = db.one("SELECT * FROM components WHERE host_id=? AND key=?", (host["id"], e["component_key"]))
        for u in sorted(_entry_users(host, comp)):
            for w in (known.get(u) or {}).get("what") or []:
                if w in CANDIDATES and (u, w) not in seen:
                    seen.add((u, w))
                    out.append({"user": u, "what": w, "entry": e["vuln"], "how": CANDIDATES[w].replace("its user", u)})
    if entries:
        for w in str(f.get("privesc") or "").split():
            if w in CANDIDATES and ("", w) not in seen:
                seen.add(("", w))
                out.append({"user": "", "what": w, "entry": entries[0]["vuln"], "how": CANDIDATES[w]})
    return out


def _entry_users(host, comp) -> set:
    """Who handles the requests of an entry's component: the users of its own listeners; for code served through a
    web server (PHP and the like), the users of the PHP pools nginx hands requests to, else of the public web
    listeners. Empty when the collector did not say (an older collector, no root)."""
    from .exposure import _listener_names, _data as _exp_data, component_names, host_exposure, listeners_of
    if comp is None:
        return set()
    e = host_exposure(host["facts"])
    path = (comp["path"] or "") if "path" in comp.keys() else ""
    names = component_names(comp)
    if comp["class"] == "exposure":
        from .noauth import services
        names |= {n.lower() for n in (services().get(comp["name"]) or {}).get("names") or []}
    own = [x for x in listeners_of(e, names, comp["name"]) if x["reach"] == "public"]
    own += [x for x in e["listeners"] if path and (x.get("exe") or "").replace(" (deleted)", "") == path
            and x["reach"] == "public" and x not in own]
    users = {x.get("user") for x in own if x.get("user")}
    if users:
        return users
    if comp["name"].lower().startswith("php") or comp["class"] in ("ecosystem", "application", "exposure"):
        f = loads(host["facts"], {}) or {}
        pools = {p.split("|")[3] for p in str(f.get("php.fpm_pools") or "").split()
                 if len(p.split("|")) > 3 and p.split("|")[2] == "up" and p.split("|")[3] not in ("", "-")}
        if pools and comp["class"] != "exposure":
            return pools
        web = set(_exp_data().get("web_servers") or [])
        return {x.get("user") for x in e["public"] if x.get("user") and _listener_names(x) & web}
    return set()


def foothold(db: Database, host, entries: list) -> tuple:
    """(misconfigurations that make an entry root, credentials that reach beyond the host) for a host's entries:
    lists of {user, what, how, entry}. A user the collector reported nothing for adds nothing."""
    f = loads(host["facts"], {}) or {}
    known = ((f.get("exposure") or {}).get("users") or {}) if isinstance(f.get("exposure"), dict) else {}
    mis, piv, seen = [], [], set()
    for e in entries:
        comp = db.one("SELECT * FROM components WHERE host_id=? AND key=?", (host["id"], e["component_key"]))
        for u in sorted(_entry_users(host, comp)):
            for w in (known.get(u) or {}).get("what") or []:
                if (u, w) in seen:
                    continue
                seen.add((u, w))
                item = {"user": u, "what": w, "entry": e["vuln"]}
                if w in MISCONFIG:
                    mis.append(dict(item, how=MISCONFIG[w].replace("its user", u)))
                elif w in PIVOTS:
                    piv.append(dict(item, how=PIVOTS[w].replace("its home", f"{u}'s home").replace("its user", u)))
    if f.get("cloud") and entries:
        piv.append({"user": "", "what": f"cloud-{f['cloud']}", "entry": entries[0]["vuln"], "how": CLOUD_PIVOT})
    mis.sort(key=lambda i: (i["what"] != "root", i["what"]))
    return mis, piv


def _entry_reachable(db: Database, host, e: dict) -> bool:
    comp = db.one("SELECT * FROM components WHERE host_id=? AND key=?", (host["id"], e["component_key"]))
    vuln = db.one("SELECT * FROM vulns WHERE id=?", (e["vuln"],))
    return reachable(host, comp, vuln)[0]


def _item(row, basis: str) -> dict:
    return {"finding_id": row["id"], "vuln": row["vuln_id"], "component": row["comp_name"],
            "component_key": row["component_key"],
            "verdict": row["verdict"], "state": row["state"], "severity": row["severity"],
            "cvss": row["cvss_score"], "vector": row["cvss_vector"], "kev": bool(row["kev"]),
            "published": row["published"], "basis": basis}


def _ordered(items: list) -> list:
    """What anchors the path first: affected before possibly-affected, then KEV, then severity, then the newest."""
    items = sorted(items, key=lambda i: i["published"] or "", reverse=True)
    return sorted(items, key=lambda i: (i["verdict"] != "affected", not i["kev"], -sev_rank(i["severity"] or "unknown")))


ANCHOR_MIN_SEVERITY = "high"  # an entry below this (and not KEV) does not make a path P1


def _anchors(entries: list) -> list:
    """Entries that can carry a P1 path: affected, and high severity or known exploited."""
    return [e for e in entries if e["verdict"] == "affected"
            and (e["kev"] or sev_rank(e["severity"] or "unknown") >= sev_rank(ANCHOR_MIN_SEVERITY))]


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
        if r["weak"] in ("subsystem-absent", "unbounded", "module-not-loadable", "feature-off"):
            continue  # weak evidence does not build a path
        c = classify(r)
        if c is None:
            continue
        h = by_host.setdefault(r["host_id"], {"entry": [], "escalation": [], "units": {"entry": set(), "escalation": set()}})
        h[c[0]].append(_item(r, c[1]))
        h["units"][c[0]].add(unit_id(_unit_key(r)))
    if not by_host:
        return []
    hosts = {r["id"]: r for r in db.q("SELECT * FROM hosts WHERE id IN (%s)" % ",".join("?" * len(by_host)),
                                      list(by_host))}
    out = []
    for hid, h in by_host.items():
        if not h["entry"]:
            continue  # local escalations alone are not a path from outside
        host = hosts.get(hid)
        exposure, source = effective_exposure(host) if host is not None else ("unknown", "none")
        if exposure == "internet":
            # an entry is from the internet only if its service is reachable there (listeners, when collected)
            reach = [e for e in h["entry"] if _entry_reachable(db, host, e)]
            if not reach:
                exposure = "internet (entry service not listening publicly)"
            else:
                h["entry"] = reach
        entries = _ordered(h["entry"])
        escal = _ordered(h["escalation"])
        mis, piv = foothold(db, host, entries) if host is not None else ([], [])
        cand = candidates(db, host, entries) if host is not None and not escal and not mis else []
        egress = outbound(db, host, entries) if host is not None else {"egress": "", "metadata_blocked": False}
        if egress["metadata_blocked"]:
            piv = [p for p in piv if not p["what"].startswith("cloud-")]   # the firewall keeps them from it
        fresh = [e for e in entries if _age_days(e["published"], now) < FRESH_DAYS]
        to_root = bool(escal) or bool(mis)
        internet = exposure == "internet"
        kind = "remote-to-root" if to_root else "remote-entry"
        priority = "P1" if internet and (to_root or any(e["kev"] for e in entries) or fresh) else \
            "P2" if internet or to_root else "P3"
        if priority == "P1" and not _anchors(entries):
            # only possibly-affected entries (a backporting vendor's build) or medium/low ones: not an incident yet
            priority = "P2"
        e0 = entries[0]
        then = (f" then {escal[0]['component']} {escal[0]['vuln']} (local privilege escalation)" if escal else
                f" then {mis[0]['how']}" if mis else "")
        story = (f"{e0['component']} {e0['vuln']} (network, no authentication)" + then
                 + (": remote code execution to root" if to_root else ": remote compromise of the service")
                 + (f"; to root, not proven: {cand[0]['how']}" + (f" (and {len(cand) - 1} more)" if len(cand) > 1
                                                                     else "") if cand else "")
                 + (f"; beyond the host: {piv[0]['how']}" + (f" (and {len(piv) - 1} more)" if len(piv) > 1 else "")
                    if piv else "")
                 + ("; outbound connections from the host are dropped by its firewall (no reverse shell, no "
                    "download)" if egress["egress"] == "filtered" else
                    "; outbound only to port 443 by the host firewall" if egress["egress"] == "web-only" else "")
                 + ("" if internet else f"; exposure '{exposure}'"))
        out.append({
            "host": hid, "kind": kind, "priority": priority, "exposure": exposure, "exposure_source": source,
            "story": story,
            "fresh": bool(fresh), "newest_entry_published": max((e["published"] or "" for e in entries), default="") or None,
            "kev": any(i["kev"] for i in entries + escal),
            "entries": entries[:LISTED], "entry_count": len(entries),
            "escalations": escal[:LISTED], "escalation_count": len(escal),
            "misconfig_escalations": mis[:LISTED], "escalation_candidates": cand[:LISTED], "pivots": piv[:LISTED],
            "egress": egress["egress"] or "open-or-unknown", "metadata_blocked": egress["metadata_blocked"],
            "fix_units": {"entry": sorted(h["units"]["entry"]), "escalation": sorted(h["units"]["escalation"])},
            "confidence": "high" if e0["verdict"] == "affected" and (
                not escal or mis or (escal[0]["verdict"] == "affected" and escal[0]["basis"] == "cvss")) else "low",
        })
    order = {"P1": 0, "P2": 1, "P3": 2}
    out.sort(key=lambda p: (order[p["priority"]], p["kind"] != "remote-to-root", not p["fresh"], not p["kev"],
                            p["host"]))
    return out


RULE = "attack-path"
_ORDER = {"P1": 0, "P2": 1, "P3": 2}


def _reason(p: dict) -> str:
    fixes = ", ".join(p["fix_units"]["entry"][:3])
    return (f"{p['priority']} {p['kind']}: {p['story']}. Break it: fix the entry ({fixes or 'see entries'})"
            + (" or every escalation" if p["escalation_count"] else "") + "; GET /api/v1/attack-paths?host="
            + p["host"])


def _lag(p: dict, now: datetime) -> str:
    age = _age_days(p["newest_entry_published"], now)
    return f" The newest entry CVE was published {age * 24:.0f} h before this escalation." if age != float("inf") else ""


def sync_escalations(db: Database, log=None, now: Optional[datetime] = None) -> dict:
    """One escalation per host whose attack path reaches the policy's escalate_attack_paths priority.

    Raised when the path appears, reopened when it comes back, cleared when it is gone (the entry fixed or
    mitigated, the exposure changed). Its reason carries the path's story and how long ago the entry CVE was
    published, so a notification reads like an incident note."""
    from .findings import Findings
    now = now or datetime.now(timezone.utc)
    fs = Findings(db)
    paths = find(db, now=now)
    want: dict = {}
    hosts = {}
    for p in paths:
        if p["host"] not in hosts:
            hosts[p["host"]] = db.one("SELECT * FROM hosts WHERE id=?", (p["host"],))
        h = hosts[p["host"]]
        thr = fs.effective(h).get("escalate_attack_paths", "P1") if h is not None else None
        if thr and _ORDER[p["priority"]] <= _ORDER.get(thr, -1):
            want[p["host"]] = p
    stats = {"paths": len(paths), "raised": 0, "reopened": 0, "cleared": 0, "updated": 0}
    lags = []
    for hid, p in want.items():
        key = f"{RULE}:{hid}"
        core = _reason(p)[:900]  # the stored reason is cut at 1000
        subject = f"attack path ({p['kind']}) on {hid}"
        r = db.one("SELECT * FROM escalations WHERE dedupe_key=?", (key,))
        if r is not None and r["state"] == "open":
            if not (r["reason"] or "").startswith(core) or r["subject"] != subject:  # the path changed: say so,
                with db.tx() as c:                                                    # without re-notifying
                    c.execute("UPDATE escalations SET subject=?, reason=?, seq=? WHERE id=?",
                              (subject, (core + _lag(p, now))[:1000], db.next_seq(), r["id"]))
                stats["updated"] += 1
            continue
        reason = (core + _lag(p, now))[:1000]
        with db.tx() as c:
            seq = db.next_seq()
            if r is None:
                cur = c.execute("INSERT INTO escalations(finding_id, subject, reason, rule, raised_by, created_at,"
                                " dedupe_key, seq, scope) VALUES (?,?,?,?,?,?,?,?,?)",
                                (p["entries"][0]["finding_id"], subject, reason, RULE, SYSTEM.name, now_ts(), key, seq,
                                 dumps({"host": hid, "attack_path": True})))
                db.audit(SYSTEM, "escalation.raise", "escalation", cur.lastrowid, None,
                         {"rule": RULE, "host": hid, "kind": p["kind"]}, reason)
                stats["raised"] += 1
            else:  # answered earlier, and the path is back
                c.execute("UPDATE escalations SET state='open', subject=?, reason=?, cleared_at=NULL, cleared_by=NULL,"
                          " clear_reason=NULL, reopens=reopens+1, seq=? WHERE id=?", (subject, reason, seq, r["id"]))
                db.audit(SYSTEM, "escalation.reopen", "escalation", r["id"], {"state": "cleared"}, {"state": "open"},
                         reason)
                stats["reopened"] += 1
        age = _age_days(p["newest_entry_published"], now)
        if age != float("inf"):
            lags.append(age * 24)
    for e in db.q("SELECT * FROM escalations WHERE rule=? AND state='open'", (RULE,)):
        hid = (loads(e["scope"], {}) or {}).get("host")
        if hid not in want:
            fs.clear_escalation(SYSTEM, e["id"], "no attack path at the escalated priority on this host any more: the "
                                "entry was fixed or mitigated, the escalations were fixed, or the exposure changed")
            stats["cleared"] += 1
    if lags:
        # for paths raised or reopened now: how long after the entry CVE's publication they reached a human,
        # the number to keep in hours, not days
        stats["max_hours_since_entry_published"] = round(max(lags), 1)
    if log and (stats["raised"] or stats["reopened"]):
        log(f"attack paths: {stats['raised']} raised, {stats['reopened']} reopened, {stats['cleared']} cleared")
    return stats
