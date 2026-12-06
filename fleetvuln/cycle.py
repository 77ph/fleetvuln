"""One headless cycle (R-SCHED-1/2/4):

  [collect] -> ingest feed deltas -> re-correlate -> update findings ->
  briefing -> [notify]

Concurrency guard: an exclusive non-blocking ``flock`` on ``<data>/cycle.lock``;
an overlapping run returns ``skipped`` without touching state.  All writes are
idempotent, so a crashed or repeated cycle is harmless; notifications are
de-duplicated per (event, channel).
"""
from __future__ import annotations

import fcntl
import os
import traceback
from typing import Optional

from . import briefing, config as cfgmod, notify, plugins
from .correlate.runner import correlate
from .db import Database, SYSTEM, dumps, loads, now
from .feeds.base import Fetcher


def full_config(db: Database) -> dict:
    return {s: cfgmod.get(db, s) for s in cfgmod.CONFIG_SECTIONS}


def sync_feeds(db: Database, cfg: dict, workdir: str, only: Optional[list] = None, full: bool = False,
               log=print) -> dict:
    # one feed sync at a time across processes (cron cycle, API, CLI): concurrent syncs raced on feed_state
    # and on the same download files
    lf = open(os.path.join(workdir, "feeds.lock"), "a")
    try:
        fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        lf.close()
        log("feeds: another feed sync is running; skipped")
        return {"skipped": "another feed sync is running"}
    try:
        with db.tx() as c:  # we hold the feeds lock: a 'running' feed state is left over from a killed sync
            c.execute("UPDATE feed_state SET status='aborted' WHERE status='running'")
        return _sync_feeds_locked(db, cfg, workdir, only, full, log)
    finally:
        fcntl.flock(lf, fcntl.LOCK_UN)
        lf.close()


def _sync_feeds_locked(db: Database, cfg: dict, workdir: str, only: Optional[list], full: bool, log) -> dict:
    feeds_cfg = cfg["feeds"]
    fetcher = Fetcher(offline=bool(feeds_cfg.get("offline")),
                      allow_redirect_hosts=[h for h in feeds_cfg.get("allow_redirect_hosts") or [] if isinstance(h, str)])
    results: dict = {}
    for name, cls in plugins.sources(cfg).items():
        scfg = feeds_cfg.get(name, {}) or {}
        enabled = scfg.get("enabled", cls.default_enabled)
        if only and name not in only:
            continue
        if not enabled and not only:
            continue
        brk = loads((db.one("SELECT value FROM meta WHERE key=?", (f"feed_breaker:{name}",)) or {"value": "{}"})["value"]) or {}
        if not only and brk.get("next") and brk["next"] > now():
            # circuit breaker: a feed that keeps failing (e.g. unreachable from this segment) is not retried
            # every cycle; an explicit sync (CLI/API --only) always tries
            results[name] = {"skipped": f"failed {brk['fails']}x in a row; next attempt after {brk['next']}"}
            log(f"feed {name}: skipped until {brk['next']} after {brk['fails']} consecutive failures")
            continue
        try:
            results[name] = cls(db, scfg, fetcher, workdir).sync(full=full, log=log)
            brk = {}
        except Exception as e:  # a failing source degrades, never aborts
            results[name] = {"error": str(e)[:300]}
            log(f"feed {name}: {e}")
            fails = int(brk.get("fails", 0)) + 1
            brk = {"fails": fails, "next": _after_hours(min(24, 2 ** (fails - 1)))}  # 1 h, 2, 4, ... 24 h
        with db.tx() as c:
            if brk:
                c.execute("INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                          (f"feed_breaker:{name}", dumps(brk)))
            else:
                c.execute("DELETE FROM meta WHERE key=?", (f"feed_breaker:{name}",))
    try:  # vulnerabilities first seen in this sync get the exploit level their CVE already has
        from .feeds.exploits import refresh_levels
        n = refresh_levels(db)
        if n:
            log(f"exploit levels: {n} vulnerabilities changed")
    except Exception as e:  # never fail the sync on it
        log(f"exploit levels: {e}")
    return results


def _after_hours(h: float) -> str:
    from datetime import datetime, timedelta, timezone
    return (datetime.now(timezone.utc) + timedelta(hours=h)).strftime("%Y-%m-%dT%H:%M:%SZ")


def rules_fingerprint() -> str:
    """Identity of the correlation rules: engine RULES_VERSION plus the shipped data tables.  When it changes
    (an upgrade with new matching logic or data), every host needs one full pass -- an unchanged inventory alone
    would never re-evaluate existing findings under the new rules."""
    import hashlib
    from .correlate.engine import RULES_VERSION
    data = os.path.join(os.path.dirname(__file__), "data")
    h = hashlib.sha256(str(RULES_VERSION).encode())
    for fn in sorted(os.listdir(data)):
        if fn.endswith(".json"):
            with open(os.path.join(data, fn), "rb") as f:
                h.update(fn.encode() + b"\0" + f.read())
    apps_dir = os.path.join(data, "apps")  # application profiles: how extensions are named in advisories
    for fn in sorted(os.listdir(apps_dir)) if os.path.isdir(apps_dir) else []:
        if fn.endswith(".app"):
            with open(os.path.join(apps_dir, fn), "rb") as f:
                h.update(b"apps/" + fn.encode() + b"\0" + f.read())
    return h.hexdigest()


def reprioritize_if_inputs_changed(db: Database, log=print) -> Optional[int]:
    """Priority depends on inputs that do not bump change cursors (the policy, EPSS scores, listeners).  Unchanged
    hosts are no longer fully re-correlated each cycle, so recompute open findings when those inputs moved."""
    import hashlib
    from .findings import Findings
    from .policy import load_policy
    epss = db.one("SELECT last_success FROM feed_state WHERE source='epss'")
    from .exposure import host_exposure
    # what each host exposes feeds the 'reachable' condition, and listeners change without a re-correlation
    listening = [(h["id"], sorted((x["proto"], x["address"], x["port"], x["exe"], x["package"], x["reach"])
                                  for x in host_exposure(h["facts"])["listeners"]))
                 for h in db.q("SELECT id, facts FROM hosts ORDER BY id")]
    fp = hashlib.sha256((dumps(load_policy(db)) + "|" + str(epss["last_success"] if epss else "") + "|"
                         + dumps(listening)).encode()).hexdigest()
    prev = db.one("SELECT value FROM meta WHERE key='reprioritize_fingerprint'")
    if prev and prev["value"] == fp:
        return None
    n = Findings(db).reapply_mitigations()
    with db.tx() as c:
        c.execute("INSERT INTO meta(key, value) VALUES('reprioritize_fingerprint', ?)"
                  " ON CONFLICT(key) DO UPDATE SET value=excluded.value", (fp,))
    log(f"reprioritized open findings after policy/EPSS change: {n} updated")
    return n


def run_cycle(db: Database, workdir: str, feeds: bool = True, collect: bool = False, log=print) -> dict:
    os.makedirs(workdir, exist_ok=True)
    lock_path = os.path.join(workdir, "cycle.lock")
    lf = open(lock_path, "a+")
    try:
        fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lf.close()
        return {"status": "skipped", "reason": "another cycle is running"}
    try:
        with db.tx() as c:  # we hold the cycle lock: any 'running' row is left over from a killed cycle
            c.execute("UPDATE cycles SET status='aborted', finished_at=COALESCE(finished_at, ?) WHERE status='running'",
                      (now(),))
        cfgmod.install_aliases(db)
        cfg = full_config(db)
        prev = db.one("SELECT to_seq, corr_seq FROM cycles WHERE status='ok' AND to_seq IS NOT NULL ORDER BY id DESC LIMIT 1")
        since = prev["to_seq"] if prev else None  # briefing: what is new since the last cycle
        corr_since = (prev["corr_seq"] if prev["corr_seq"] is not None else prev["to_seq"]) if prev else None
        corr_upto = None
        with db.tx() as c:
            cid = c.execute("INSERT INTO cycles(started_at, status, from_seq) VALUES (?,?,?)",
                            (now(), "running", since)).lastrowid
        stats: dict = {}
        errors: list = []
        status = "ok"
        try:
            if collect:
                from .collect import collect_hosts
                stats["collect"] = collect_hosts(db, cfg, log=log)
            if feeds:
                stats["feeds"] = sync_feeds(db, cfg, workdir, log=log)
                errors += [f"feed {k}: {v['error']}" for k, v in stats["feeds"].items() if isinstance(v, dict) and "error" in v]
            # snapshot first: inventory or feed changes committed while correlating (API push, API feed sync)
            # have seq > corr_upto and are picked up by the next cycle instead of being skipped for good
            corr_upto = db.current_seq()
            rules = rules_fingerprint()
            prev_rules = db.one("SELECT value FROM meta WHERE key='rules_fingerprint'")
            if corr_since is not None and (prev_rules is None or prev_rules["value"] != rules):
                log("correlation rules changed since the last cycle: full pass over all hosts")
                corr_since = None
            stats["correlation"] = correlate(db, since_seq=corr_since, until_seq=corr_upto, log=log)
            if not stats["correlation"].get("errors"):
                with db.tx() as c:
                    c.execute("INSERT INTO meta(key, value) VALUES('rules_fingerprint', ?)"
                              " ON CONFLICT(key) DO UPDATE SET value=excluded.value", (rules,))
            stats["reprioritized"] = reprioritize_if_inputs_changed(db, log)
            from . import attack_paths
            stats["attack_paths"] = attack_paths.sync_escalations(db, log)
            errors += [f"host {e['host']}: {e['error']}" for e in stats["correlation"].get("errors", [])]
        except Exception as e:
            status = "failed"
            errors.append(f"{e}\n{traceback.format_exc()[-1500:]}")
            log(f"cycle failed: {e}")
        to_seq = db.current_seq()
        with db.tx() as c:
            c.execute("UPDATE cycles SET finished_at=?, status=?, to_seq=?, corr_seq=?, stats=?, errors=? WHERE id=?",
                      (now(), status, to_seq if status == "ok" else None, corr_upto if status == "ok" else None,
                       dumps(stats), dumps(errors), cid))
        db.audit(SYSTEM, "cycle.run", "cycle", cid, None, {"status": status, "from_seq": since, "to_seq": to_seq})
        brief = briefing.build(db, since=since or 0)
        # every open escalation, not the briefing's capped list: the oldest must not go unsent behind newer ones;
        # each is sent once per channel (and again when reopened), so listing them every cycle costs nothing
        events = [{"type": "escalation", "title": e["subject"],
                   # a reopened escalation is news again
                   "dedupe_key": f"escalation:{e['id']}" + (f":{e['reopens']}" if e.get("reopens") else ""),
                   "text": f"{e['subject']}\nreason: {e['reason']}\nraised by: {e['raised_by']}", "escalation": e}
                  for e in (dict(r) for r in db.q("SELECT * FROM escalations WHERE state='open' ORDER BY id"))]
        if brief["summary"]["needs_decision"] and status == "ok":
            events.append({"type": "cycle", "dedupe_key": f"cycle:{cid}", "title": f"cycle {cid}: "
                           f"{brief['summary']['needs_decision']} decisions needed "
                           f"({brief['summary']['needs_decision_findings']} findings)",
                           "text": "\n".join(f"{u['priority']} {u['action']} {u['target']} -> {u['to'] or '?'}"
                                             f" ({u['vuln_count']} vulns, {len(u['hosts'])} hosts)"
                                             for u in brief["needs_decision"][:15]),
                           "summary": brief["summary"]})
        stats["notify"] = notify.dispatch(db, cfg, events, log=log)
        return {"status": status, "cycle_id": cid, "from_seq": since, "to_seq": to_seq, "stats": stats,
                "errors": errors, "briefing": brief}
    finally:
        fcntl.flock(lf, fcntl.LOCK_UN)
        lf.close()
