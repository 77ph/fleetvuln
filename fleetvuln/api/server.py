"""HTTP API (the primary interface, R-API-*), plus the optional oversight UI.

Stdlib only (``http.server``).  Bind to localhost by default; put a TLS
reverse proxy in front, or configure ``server.tls_cert``/``tls_key``.

Conventions for agents (R-API-4):
* JSON in, JSON out; errors are ``{"error": {"code", "message", "details"}}``.
* Lists: ``limit`` (<=1000) + opaque ``cursor``; stable ordering by id (or by
  ``seq`` when ``since_seq`` is given); response carries ``next_cursor``.
* Deltas: ``since_seq`` on findings/vulns/hosts/audit, or ``GET /changes``.
* Writes are idempotent by nature (same state -> no-op) and also accept an
  ``Idempotency-Key`` header (replayed response; 409 if reused with a
  different body).
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import sqlite3
import ssl
import sys
import threading
import time
import traceback
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Optional
from urllib.parse import parse_qs, urlsplit

from .. import __version__, auth, briefing, config as cfgmod, inventory
from ..correlate.engine import Correlator
from ..db import Actor, Database, dumps, loads, now, redact
from ..findings import OPEN_STATES, TRANSITIONS, Findings, LifecycleError, finding_dict
from ..inventory import InventoryError
from ..policy import effective_for_host, load_policy, validate_policy
from ..query import DIMENSIONS, QueryError, finding_stats, finding_where


class APIError(Exception):
    def __init__(self, status: int, code: str, message: str, details: Any = None):
        super().__init__(message)
        self.status, self.code, self.message, self.details = status, code, message, details


class Request:
    def __init__(self, method: str, path: str, query: dict, headers, body: bytes, params: dict, actor: Optional[Actor]):
        self.method, self.path, self.query, self.headers, self.body = method, path, query, headers, body
        self.params, self.actor = params, actor
        self._json = None

    def q(self, name: str, default: Any = None) -> Any:
        v = self.query.get(name)
        return v[0] if v else default

    def qlist(self, name: str) -> list:
        out = []
        for v in self.query.get(name, []):
            out.extend(x for x in v.split(",") if x)
        return out

    def qbool(self, name: str) -> Optional[bool]:
        v = self.q(name)
        if v is None:
            return None
        return v.lower() in ("1", "true", "yes")

    def qint(self, name: str, default: Optional[int] = None) -> Optional[int]:
        v = self.q(name)
        if v is None or v == "":
            return default
        try:
            n = int(v)
        except ValueError:
            raise APIError(400, "invalid_parameter", f"'{name}' must be an integer")
        if not -(1 << 62) < n < (1 << 62):
            raise APIError(400, "invalid_parameter", f"'{name}' is out of range")
        return n

    @property
    def json(self) -> dict:
        if self._json is None:
            if not self.body:
                self._json = {}
            else:
                try:
                    self._json = json.loads(self.body)
                except (ValueError, RecursionError) as e:
                    raise APIError(400, "invalid_json", f"request body is not valid JSON: {str(e)[:120]}")
                if not isinstance(self._json, dict):
                    raise APIError(400, "invalid_json", "request body must be a JSON object")
        return self._json


ROUTES: list[dict] = []


def route(method: str, pattern: str, scope: Optional[str], summary: str, **doc):
    rx = re.compile("^" + re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", pattern) + "$")

    def deco(fn: Callable):
        ROUTES.append({"method": method, "pattern": pattern, "rx": rx, "scope": scope, "fn": fn,
                       "summary": summary, **doc})
        return fn
    return deco


MAX_UNIT_IDS = 50000  # a unit moved by its id: a kernel unit can hold thousands of findings

# --------------------------------------------------------------------------- helpers

def enc_cursor(d: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")


def dec_cursor(s: Optional[str]) -> dict:
    if not s:
        return {}
    try:
        return json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
    except Exception:
        raise APIError(400, "invalid_cursor", "cursor is not valid")


def paginate(db: Database, req: Request, base_sql: str, where: list, params: list, order: str = "id",
             transform: Callable = dict, default_limit: int = 100) -> dict:
    limit = max(1, min(int(req.qint("limit", default_limit)), 1000))
    since_seq = req.qint("since_seq")
    cur = dec_cursor(req.q("cursor"))
    key = order
    if since_seq is not None and order == "id":
        key = "seq"
        where = where + [f"{key} > ?"]
        params = params + [since_seq]
    if cur.get("after") is not None:
        where = where + [f"{key} > ?"]
        params = params + [cur["after"]]
    sql = base_sql + (" WHERE " + " AND ".join(where) if where else "") + f" ORDER BY {key} LIMIT ?"
    rows = db.q(sql, params + [limit + 1])
    more = len(rows) > limit
    rows = rows[:limit]
    items = [transform(r) for r in rows]
    return {"items": items, "count": len(items),
            "next_cursor": enc_cursor({"after": rows[-1][key]}) if more and rows else None,
            "seq": db.current_seq()}


def need(d: dict, *keys: str) -> None:
    missing = [k for k in keys if d.get(k) in (None, "")]
    if missing:
        raise APIError(422, "missing_fields", f"missing required field(s): {', '.join(missing)}", {"missing": missing})


def host_dict(r, db: Optional[Database] = None, stale_days: int = 7) -> dict:
    d = dict(r)
    d["labels"] = loads(d.pop("labels"), {})
    d["groups"] = loads(d.pop("groups_"), [])
    d["reachability"] = loads(d["reachability"], {})
    d["facts"] = loads(d["facts"], {})
    d["distro_ecosystems"] = loads(d["distro_ecosystems"], {})
    d["eol"] = None if d["eol"] is None else bool(d["eol"])
    d["stale"] = inventory.host_is_stale(r, stale_days)
    return d


def comp_dict(r) -> dict:
    d = dict(r)
    d["extra"] = loads(d["extra"], {})
    return d


def vuln_dict(r) -> dict:
    d = dict(r)
    for k in ("refs", "sources", "distro_priority"):
        d[k] = loads(d[k], None)
    if isinstance(d.get("distro_priority"), dict):
        d["distro_priority"] = {k: v for k, v in d["distro_priority"].items() if not k.startswith("_")}
    d["kev"] = bool(d["kev"])
    return d


class App:
    def __init__(self, db: Database, workdir: str):
        self.db = db
        self.workdir = workdir
        self.bg_lock = threading.Lock()
        self.bg: dict = {}
        self.bg_running: set = set()

    def start_bg(self, key: str, fn: Callable[[], None]) -> bool:
        """Single-flight background job: False if a job with this key is already running."""
        with self.bg_lock:
            if key in self.bg_running:
                return False
            self.bg_running.add(key)

        def wrapper():
            try:
                fn()
            finally:
                with self.bg_lock:
                    self.bg_running.discard(key)
        threading.Thread(target=wrapper, daemon=True).start()
        return True

    def policy(self) -> dict:
        return load_policy(self.db)

    def stale_days(self) -> int:
        return int(self.policy()["defaults"].get("stale_inventory_days", 7))

    def findings(self) -> Findings:
        return Findings(self.db)


# --------------------------------------------------------------------------- meta

@route("GET", "/api/v1/health", None, "Liveness and version (no auth)")
def h_health(app: App, req: Request):
    return 200, {"status": "ok", "version": __version__, "api": "v1", "time": now()}


@route("GET", "/api/v1/whoami", "read", "The calling token's identity and scopes")
def h_whoami(app: App, req: Request):
    a = req.actor
    return 200, {"name": a.name, "kind": a.kind, "scopes": sorted(a.scopes), "token_id": a.token_id}


@route("GET", "/api/v1/openapi.json", None, "OpenAPI 3.1 description of this API (no auth)")
def h_openapi(app: App, req: Request):
    from .openapi import build
    return 200, build(ROUTES)


# --------------------------------------------------------------------------- briefing / cycles

@route("GET", "/api/v1/briefing", "read", "Consumption-ready per-cycle briefing",
       params={"since": "change cursor (seq); default: start of the latest cycle",
               "limit": "max remediation units (40; 0: all). Cut lists are named in 'truncated'",
               "compact": "bool: counts and one line per decision unit, no per-finding detail"})
def h_briefing(app: App, req: Request):
    b = briefing.build(app.db, since=req.qint("since"), limit=req.qint("limit", 40))
    return 200, briefing.compact(b) if req.qbool("compact") else b


@route("GET", "/api/v1/attack-paths", "read",
       "Attack paths: a remote unauthenticated entry plus a local escalation to root on one host, most urgent first",
       params={"host": "only this host", "priority": "only this priority (P1, P2, P3)"})
def h_attack_paths(app: App, req: Request):
    from .. import attack_paths
    paths = attack_paths.find(app.db)
    host, prio = req.q("host"), req.q("priority")
    paths = [p for p in paths if (not host or p["host"] == host) and (not prio or p["priority"] == prio)]
    return 200, {"items": paths, "total": len(paths)}


@route("GET", "/api/v1/briefing/unit", "read", "Every finding id of one remediation unit (the briefing lists 200)",
       params={"unit": "the unit's 'unit' value from the briefing"})
def h_briefing_unit(app: App, req: Request):
    unit = req.q("unit")
    if not unit:
        raise APIError(400, "missing_parameter", "'unit' is required")
    ids = briefing.unit_finding_ids(app.db, unit)
    if ids is None:
        raise APIError(404, "not_found", "no open remediation unit with this id (it may have been handled)")
    return 200, {"unit": unit, "finding_count": len(ids), "finding_ids": ids}


def _run_cycle_bg(app: App, feeds: bool, collect: bool) -> None:
    from ..cycle import run_cycle
    logs: list = []
    try:
        res = run_cycle(Database(app.db.path), app.workdir, feeds=feeds, collect=collect, log=logs.append)
        res.pop("briefing", None)
        app.bg["cycle"] = {"finished_at": now(), "result": res, "log": logs[-50:]}
    except Exception as e:  # pragma: no cover
        app.bg["cycle"] = {"finished_at": now(), "error": str(e), "log": logs[-50:]}


@route("POST", "/api/v1/cycles", "agent", "Run a cycle (collect? -> feeds -> correlate -> briefing)",
       body={"feeds": "bool, default true", "collect": "bool, default false (pull collectors over ssh etc.)",
             "wait": "bool, default false: run synchronously and return the result incl. briefing"})
def h_cycle_run(app: App, req: Request):
    b = req.json
    feeds = b.get("feeds", True)
    collect = b.get("collect", False)
    if b.get("wait") or req.qbool("wait"):
        from ..cycle import run_cycle
        logs: list = []
        res = run_cycle(app.db, app.workdir, feeds=feeds, collect=collect, log=logs.append)
        res["log"] = logs[-100:]
        return (200 if res["status"] != "skipped" else 409), res
    if not app.start_bg("cycle", lambda: _run_cycle_bg(app, feeds, collect)):
        raise APIError(409, "already_running", "a background cycle is already running; poll /api/v1/cycles?limit=1")
    return 202, {"status": "started", "poll": "/api/v1/cycles?limit=1", "started_at": now()}


@route("GET", "/api/v1/cycles", "read", "Cycle history (newest first)")
def h_cycles(app: App, req: Request):
    limit = max(1, min(req.qint("limit", 20), 200))
    rows = [dict(r, stats=loads(r["stats"], {}), errors=loads(r["errors"], []))
            for r in app.db.q("SELECT * FROM cycles ORDER BY id DESC LIMIT ?", (limit,))]
    return 200, {"items": rows, "background": app.bg.get("cycle")}


@route("GET", "/api/v1/changes", "read", "Unified delta feed: ids of everything changed after a cursor",
       params={"since": "change cursor (seq), required"})
def h_changes(app: App, req: Request):
    since = req.qint("since")
    if since is None:
        raise APIError(400, "missing_parameter", "'since' is required (use 0 for everything)")
    lim = 5000
    out = {"since": since, "until": app.db.current_seq()}
    for name, sql in (("findings", "SELECT id, seq FROM findings WHERE seq>? ORDER BY seq LIMIT ?"),
                      ("vulns", "SELECT id, seq FROM vulns WHERE seq>? ORDER BY seq LIMIT ?"),
                      ("hosts", "SELECT id, seq FROM hosts WHERE seq>? ORDER BY seq LIMIT ?"),
                      ("mitigations", "SELECT id, seq FROM mitigations WHERE seq>? ORDER BY seq LIMIT ?"),
                      ("escalations", "SELECT id, seq FROM escalations WHERE seq>? ORDER BY seq LIMIT ?")):
        rows = app.db.q(sql, (since, lim + 1))
        out[name] = [r["id"] for r in rows[:lim]]
        if len(rows) > lim:
            out["until"] = min(out["until"], rows[lim - 1]["seq"])
            out["truncated"] = True
    return 200, out


# --------------------------------------------------------------------------- inventory

@route("GET", "/api/v1/hosts", "read", "List hosts",
       params={"label": "key:value (repeatable)", "group": "group name", "os_id": "", "eol": "bool", "stale": "bool",
               "kind": "", "q": "substring of id/name"})
def h_hosts(app: App, req: Request):
    where, params = [], []
    if req.q("os_id"):
        where.append("os_id=?"); params.append(req.q("os_id"))
    if req.q("kind"):
        where.append("kind=?"); params.append(req.q("kind"))
    if req.qbool("eol") is not None:
        where.append("COALESCE(eol,0)=?"); params.append(int(req.qbool("eol")))
    if req.q("q"):
        where.append("(id LIKE ? OR name LIKE ?)"); params += [f"%{req.q('q')}%"] * 2
    sd = app.stale_days()
    # every filter runs in SQL, before LIMIT: filtering a page afterwards gave short pages and wrong cursors
    for k, v in (x.split(":", 1) for x in req.qlist("label") if ":" in x):
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", k):
            raise APIError(400, "invalid_parameter", "label keys are letters, digits, '_', '.', '-'")
        where.append("json_extract(labels, ?) = ?"); params += [f'$."{k}"', v]
    if req.q("group"):
        where.append("EXISTS (SELECT 1 FROM json_each(groups_) WHERE value=?)"); params.append(req.q("group"))
    if req.qbool("stale") is not None:
        from datetime import timedelta
        cutoff = (datetime.now(timezone.utc) - timedelta(days=sd)).strftime("%Y-%m-%dT%H:%M:%SZ")
        cond = "(last_inventory_at IS NULL OR last_inventory_at < ?)"
        where.append(cond if req.qbool("stale") else f"NOT {cond}"); params.append(cutoff)
    res = paginate(app.db, req, "SELECT * FROM hosts", where, params, transform=lambda r: host_dict(r, stale_days=sd))
    res["count"] = len(res["items"])
    ids = [h["id"] for h in res["items"]]
    counts = {r["host_id"]: r["n"] for r in app.db.q(
        f"SELECT host_id, COUNT(*) n FROM findings WHERE host_id IN ({','.join('?' * len(ids))}) AND state IN "
        f"({','.join('?' * len(OPEN_STATES))}) GROUP BY host_id", (*ids, *OPEN_STATES))} if ids else {}
    for h in res["items"]:
        h["open_findings"] = counts.get(h["id"], 0)
    return 200, res


def _host(app: App, hid: str):
    r = app.db.one("SELECT * FROM hosts WHERE id=?", (hid,))
    if r is None:
        r2 = app.db.one("SELECT host_id FROM host_aliases WHERE alias=?", (hid,))
        if r2:
            r = app.db.one("SELECT * FROM hosts WHERE id=?", (r2["host_id"],))
    if r is None:
        raise APIError(404, "not_found", f"host '{hid}' not found")
    return r


@route("GET", "/api/v1/hosts/{host_id}", "read", "Host detail (id or alias)")
def h_host(app: App, req: Request):
    r = _host(app, req.params["host_id"])
    d = host_dict(r, stale_days=app.stale_days())
    d["aliases"] = [dict(x) for x in app.db.q("SELECT alias, kind FROM host_aliases WHERE host_id=?", (r["id"],))]
    d["components_by_class"] = {x["class"]: x["n"] for x in app.db.q(
        "SELECT class, COUNT(*) n FROM components WHERE host_id=? GROUP BY class", (r["id"],))}
    d["findings_by_state"] = {x["state"]: x["n"] for x in app.db.q(
        "SELECT state, COUNT(*) n FROM findings WHERE host_id=? GROUP BY state", (r["id"],))}
    ctx = Correlator(app.db, app.policy()).host_context(r)
    d["advisory_coverage"] = {"ecosystems": ctx.ecosystems, "lineage": ctx.lineage,
                              "covered": bool(ctx.ecosystems), "stale": ctx.stale}
    d["effective_policy"] = effective_for_host(app.policy(), r)
    return 200, d


@route("PUT", "/api/v1/hosts/{host_id}", "agent", "Create/update host metadata (labels, groups, reachability, eol)",
       body={"labels": "object", "groups": "list", "reachability": "object {method: ssh|local|docker|manifest, target, ...}",
             "kind": "host|image|appliance", "eol": "bool override", "name": "str"})
def h_host_put(app: App, req: Request):
    b = dict(req.json)
    b["id"] = req.params["host_id"]
    for k, typ in (("name", str), ("kind", str), ("labels", dict), ("groups", list), ("reachability", dict),
                   ("owner", str)):
        if k in b and b[k] is not None and not isinstance(b[k], typ):
            raise APIError(400, "invalid_value", f"'{k}' must be a {typ.__name__}")
    if b.get("kind") not in (None, "host", "image", "appliance"):
        raise APIError(400, "invalid_value", "'kind' must be host, image or appliance")
    old = app.db.one("SELECT * FROM hosts WHERE id=?", (b["id"],))
    if "reachability" in b and "admin" not in req.actor.scopes and \
            (b["reachability"] or {}) != (loads(old["reachability"], {}) if old else {}):
        # how the server connects to a host (ssh target, jump host, identity, image) is an operator decision
        raise APIError(403, "forbidden", "changing reachability requires the 'admin' scope")
    if old:
        for k, col in (("labels", "labels"), ("groups", "groups_"), ("reachability", "reachability")):
            b.setdefault(k, loads(old[col], None))
        b.setdefault("name", old["name"])
        b.setdefault("kind", old["kind"])
    try:
        cfgmod.upsert_host_meta(app.db, b, req.actor)
    except cfgmod.ConfigError as e:
        raise APIError(422, "invalid_host", str(e))
    return 200, host_dict(app.db.one("SELECT * FROM hosts WHERE id=?", (b["id"],)), stale_days=app.stale_days())


@route("DELETE", "/api/v1/hosts/{host_id}", "admin", "Remove a host and its inventory/findings (audited)",
       params={"reason": "required"})
def h_host_del(app: App, req: Request):
    r = _host(app, req.params["host_id"])
    reason = req.q("reason") or req.json.get("reason")
    if not reason:
        raise APIError(422, "reason_required", "deleting a host requires a reason")
    with app.db.tx() as c:
        c.execute("DELETE FROM hosts WHERE id=?", (r["id"],))
        app.db.audit(req.actor, "host.delete", "host", r["id"], {"name": r["name"]}, None, reason)
    return 200, {"deleted": r["id"]}


@route("GET", "/api/v1/hosts/{host_id}/components", "read", "Components of a host",
       params={"class": "package|source-build|kernel|ecosystem|firmware|image", "q": "name substring"})
def h_components(app: App, req: Request):
    r = _host(app, req.params["host_id"])
    where, params = ["host_id=?"], [r["id"]]
    if req.q("class"):
        where.append("class=?"); params.append(req.q("class"))
    if req.q("q"):
        where.append("(name LIKE ? OR source_name LIKE ?)"); params += [f"%{req.q('q')}%"] * 2
    return 200, paginate(app.db, req, "SELECT * FROM components", where, params, transform=comp_dict, default_limit=500)


@route("POST", "/api/v1/inventory", "inventory", "Submit inventory: collector output (text) or a JSON manifest",
       params={"host_id": "optional explicit host identity (else machine-id / hostname)"},
       body={"_": "text/plain collector output, or application/json manifest {host, os, kernel, components, mode, origin}"})
def h_inventory(app: App, req: Request):
    text = req.body.decode("utf-8", "replace")
    actor = req.actor
    try:
        if "agent" in actor.scopes:
            res = inventory.ingest_text(app.db, text, actor, host_id=req.q("host_id"),
                                        origin=req.q("origin", "collector"))
        else:
            # push collector (inventory-only token): it reports what it sees on ONE host and decides nothing
            parsed = inventory.parse_inventory_text(text)
            # an SBOM and the collector describe the same host side by side: neither may replace the other
            push_origin = "sbom" if str(parsed.get("origin", "")).startswith("sbom:") else "collector"
            manifest = inventory.restrict_push_manifest(parsed)
            if actor.bound_host:
                if req.q("host_id") not in (None, "", actor.bound_host):
                    raise APIError(403, "forbidden", f"this token may only submit inventory for host {actor.bound_host!r}")
                hid = actor.bound_host
            else:
                if req.q("host_id"):
                    raise APIError(403, "forbidden", "an unbound inventory token cannot choose the host id")
                hid = inventory.resolve_host_id(app.db, manifest, None)
                old = app.db.one("SELECT last_inventory_at FROM hosts WHERE id=?", (hid,))
                # an unbound token may claim only a new host or one the operator declared that never reported.
                # A machine-id is an identifier, not a secret (read tokens see it), so it never authorises a claim.
                if old and old["last_inventory_at"]:
                    raise APIError(403, "forbidden",
                                   f"host {hid!r} has already reported and this token is not bound to it; create a "
                                   f"host-bound token: fleetvuln token create NAME --scopes inventory --host {hid}")
            res = inventory.ingest(app.db, manifest, actor, host_id=hid, origin=push_origin, mode="replace")
            if not actor.bound_host:
                auth.bind_token(app.db, actor.token_id, hid)
                res["token_bound_to"] = hid
    except InventoryError as e:
        raise APIError(422, "invalid_inventory", str(e))
    except ValueError as e:
        raise APIError(400, "invalid_inventory", str(e))
    res["next"] = "correlation runs in the next cycle (POST /api/v1/cycles) or immediately with ?correlate=true"
    if req.qbool("correlate"):
        from ..correlate.runner import correlate
        res["correlation"] = correlate(app.db, host_ids=[res["host_id"]])
    return 200, res


@route("POST", "/api/v1/scans", "agent", "Import an external scan (nmap -oX) as evidence of what the internet reaches",
       params={"host": "optional: put the whole scan on this host (a public address NAT forwards to it)",
               "vantage": "where the scan ran from: internet (the only one used for now)",
               "correlate": "bool: re-evaluate the hosts now"},
       body={"_": "nmap XML output"})
def h_scan_import(app: App, req: Request):
    from .. import scan
    try:
        res = scan.import_scan(app.db, req.body, req.actor, host=req.q("host"), vantage=req.q("vantage", "internet"))
    except scan.ScanError as e:
        raise APIError(422, "invalid_scan", str(e))
    if req.qbool("correlate") and res["hosts"]:
        from ..correlate.runner import correlate
        res["correlation"] = correlate(app.db, host_ids=res["hosts"])
    return 200, res


@route("POST", "/api/v1/hosts/{host_id}/components", "agent",
       "Declare components found by the agent/operator (e.g. a hand-built binary)",
       body={"components": "[{class: source-build|firmware|ecosystem, name, version, path, cpe, detection}]",
             "mode": "merge (default) | replace (replaces only components of the same origin)",
             "origin": "label for this source, default 'agent'"})
def h_declare(app: App, req: Request):
    b = req.json
    need(b, "components")
    for c in b["components"]:
        need(c, "name")
        c.setdefault("class", "source-build")
        c.setdefault("detection", f"declared by {req.actor.kind} '{req.actor.name}'")
        if c["class"] == "package":
            raise APIError(422, "invalid_component", "packages come from collectors; declare source-build/firmware/ecosystem")
    hid = req.params["host_id"]
    if app.db.one("SELECT 1 FROM hosts WHERE id=?", (hid,)) is None:
        raise APIError(404, "not_found", f"host '{hid}' not found (create it with PUT /api/v1/hosts/{hid})")
    res = inventory.ingest(app.db, {"host": {"id": hid}, "components": b["components"]}, req.actor, host_id=hid,
                           origin=b.get("origin", "agent"), mode=b.get("mode", "merge"))
    return 200, res


# --------------------------------------------------------------------------- vulnerabilities

@route("GET", "/api/v1/vulns", "read", "Vulnerability records (merged across sources)",
       params={"since_seq": "delta cursor", "q": "id or text", "kev": "bool", "min_severity": "", "affecting": "bool: only those with open findings"})
def h_vulns(app: App, req: Request):
    where, params = [], []
    if req.qbool("kev"):
        where.append("kev=1")
    if req.q("q"):
        where.append("(id LIKE ? OR summary LIKE ?)"); params += [f"%{req.q('q')}%"] * 2
    if req.q("min_severity"):
        from ..cvss import SEVERITY_ORDER
        sev = [s for s, r in SEVERITY_ORDER.items() if r >= SEVERITY_ORDER.get(req.q("min_severity"), 0)]
        where.append(f"severity IN ({','.join('?' * len(sev))})"); params += sev
    if req.qbool("affecting"):
        where.append(f"id IN (SELECT vuln_id FROM findings WHERE state IN ({','.join('?' * len(OPEN_STATES))}))")
        params += list(OPEN_STATES)
    return 200, paginate(app.db, req, "SELECT * FROM vulns", where, params, transform=vuln_dict)


@route("GET", "/api/v1/vulns/{vuln_id}", "read", "One vulnerability with per-source applicability statements")
def h_vuln(app: App, req: Request):
    vid = req.params["vuln_id"]
    r = app.db.one("SELECT * FROM vulns WHERE id=?", (vid,))
    if r is None:
        raise APIError(404, "not_found", f"vulnerability '{vid}' not known (feeds not synced yet?)")
    d = vuln_dict(r)
    rows = app.db.q("SELECT a.* FROM affected a JOIN advisory_vulns av ON av.advisory_id=a.advisory_id WHERE av.vuln_id=?"
                    " ORDER BY a.kind, a.ecosystem, a.package LIMIT 500", (vid,))
    d["affected"] = [{"advisory": x["advisory_id"], "kind": x["kind"], "ecosystem": x["ecosystem"], "package": x["package"],
                      "ranges": loads(x["ranges"], []), "status": x["status"], "meta": loads(x["meta"], {})} for x in rows]
    d["findings"] = [dict(x) for x in app.db.q("SELECT id, host_id, component_key, verdict, state, priority FROM findings"
                                               " WHERE vuln_id=? ORDER BY id LIMIT 500", (vid,))]
    return 200, d


@route("GET", "/api/v1/explain", "read", "Explain the verdict for a host x vulnerability (computed now, incl. not-affected)",
       params={"host": "host id", "vuln": "CVE id", "component": "optional component key/name filter"})
def h_explain(app: App, req: Request):
    hid, vid = req.q("host"), req.q("vuln")
    if not hid or not vid:
        raise APIError(400, "missing_parameter", "'host' and 'vuln' are required")
    host = _host(app, hid)
    corr = Correlator(app.db, app.policy())
    ctx = corr.host_context(host)
    from ..correlate.runner import iter_evaluations
    comps = app.db.q("SELECT * FROM components WHERE host_id=?", (host["id"],))
    out = [{"component": comp_dict(comp), "explanation": ev.explanation(), "remediation": ev.remediation}
           for comp, _, ev in iter_evaluations(corr, ctx, comps, {vid}, req.q("component"))]
    existing = [finding_dict(r) for r in app.db.q("SELECT * FROM findings WHERE host_id=? AND vuln_id=?", (host["id"], vid))]
    known = bool(out or existing) or app.db.one("SELECT 1 FROM vulns WHERE id=?", (vid,)) is not None or \
        app.db.one("SELECT 1 FROM advisory_vulns WHERE vuln_id=? LIMIT 1", (vid,)) is not None
    res = {"host": host["id"], "vuln": vid, "known": known,
           "advisory_coverage": {"ecosystems": ctx.ecosystems, "eol": ctx.eol, "stale": ctx.stale},
           "evaluations": out, "findings": existing}
    if out:
        res["summary"] = f"{len(out)} component(s) evaluated"
    elif known:
        res["summary"] = "no component of this host is named by any advisory for this vulnerability"
    else:
        # "clear" and "no data" call for different next steps: a typo or a feed gap must not read as a clean bill
        res["summary"] = ("unknown vulnerability id: no synced feed has a record of it. Check the id, and whether "
                          "the feeds below cover it and are current")
        res["feeds"] = [{"source": r["source"], "status": r["status"], "last_success": r["last_success"]}
                        for r in app.db.q("SELECT source, status, last_success FROM feed_state ORDER BY source")]
    return 200, res


# --------------------------------------------------------------------------- findings


@route("GET", "/api/v1/findings", "read", "Query findings",
       params={"state": "comma list", "verdict": "comma list", "priority": "P1..P4|below-threshold", "host": "",
               "vuln": "", "open": "bool", "kev": "bool", "miss": "bool", "since_seq": "delta cursor",
               "component": "substring of component key", "label": "key:value", "applicability": "", "strategy": "",
               "class": "component class (kernel, package, ...)", "weak_evidence": "unbounded|subsystem-absent|...",
               "distro_status": "distribution triage: no-dsa|ignored|postponed|undetermined|end-of-life|...",
               "via": "fix source", "action": "remediation action", "severity": "", "effective_severity": "",
               "summary": "substring of the advisory summary",
               "full": "bool: include explanation (default true)",
               "fields": "comma list: return only these keys per item (compact output)"})
def h_findings(app: App, req: Request):
    where, params = _finding_filters(req)
    full = req.qbool("full") is not False
    fields = req.qlist("fields")

    def tr(r):
        d = finding_dict(r)
        d["kev"] = bool(d.get("kev"))
        if not full:
            d.pop("explanation", None)
            d.pop("rationale", None)
        if fields:
            d = {k: d[k] for k in fields if k in d}
        else:
            for k in ("class", "weak_evidence", "distro_status", "via", "action"):  # derived: only on request, items stay as before
                d.pop(k, None)
        return d
    derived = ", ".join(f"{DIMENSIONS[k]} AS {k}" for k in ("class", "weak_evidence", "distro_status", "via", "action"))
    base = (f"SELECT f.*, v.kev, v.summary AS vuln_summary, v.cvss_score, {derived}"
            " FROM findings f LEFT JOIN vulns v ON v.id=f.vuln_id LEFT JOIN hosts h ON h.id=f.host_id")
    order = "f.seq" if req.qint("since_seq") is not None else "f.id"
    if req.qint("since_seq") is not None:
        where.append("f.seq > ?"); params.append(req.qint("since_seq"))
    limit = max(1, min(int(req.qint("limit", 100)), 1000))
    cur = dec_cursor(req.q("cursor"))
    if cur.get("after") is not None:
        where.append(f"{order} > ?"); params.append(cur["after"])
    sql = base + (" WHERE " + " AND ".join(where) if where else "") + f" ORDER BY {order} LIMIT ?"
    rows = app.db.q(sql, params + [limit + 1])
    more = len(rows) > limit
    rows = rows[:limit]
    keycol = "seq" if order == "f.seq" else "id"
    return 200, {"items": [tr(r) for r in rows], "count": len(rows),
                 "next_cursor": enc_cursor({"after": rows[-1][keycol]}) if more else None, "seq": app.db.current_seq()}


def _finding_filters(req: Request) -> tuple[list, list]:
    try:
        return finding_where(req.qlist, req.qbool, req.q)
    except QueryError as e:
        raise APIError(400, "invalid_parameter", str(e))


@route("GET", "/api/v1/findings/stats", "read", "Grouped finding counts (same filters as /findings)",
       params={"by": "comma list of up to 4 dimensions: " + ", ".join(DIMENSIONS), "top": "max groups (default 50)",
               "...": "every /findings filter"})
def h_finding_stats(app: App, req: Request):
    where, params = _finding_filters(req)
    try:
        return 200, finding_stats(app.db, req.qlist("by"), where, params, top=req.qint("top", 50))
    except QueryError as e:
        raise APIError(400, "invalid_parameter", str(e))


@route("GET", "/api/v1/findings/{finding_id}", "read", "Finding with explanation, rationale and full audit trail")
def h_finding(app: App, req: Request):
    fid = _fid(req)
    r = app.db.one("SELECT * FROM findings WHERE id=?", (fid,))
    if r is None:
        raise APIError(404, "not_found", f"finding {fid} not found")
    d = finding_dict(r)
    v = app.db.one("SELECT * FROM vulns WHERE id=?", (r["vuln_id"],))
    d["vuln"] = vuln_dict(v) if v else None
    d["history"] = [dict(a, before=loads(a["before"]), after=loads(a["after"]), details=loads(a["details"]))
                    for a in app.db.q("SELECT * FROM audit WHERE object_type='finding' AND object_id=? ORDER BY seq", (str(fid),))]
    d["mitigation_details"] = [dict(m, scope=loads(m["scope"], {})) for m in app.db.q(
        f"SELECT * FROM mitigations WHERE id IN ({','.join('?' * len(d['mitigations'] or []))})", d["mitigations"] or [])] \
        if d["mitigations"] else []
    d["allowed_transitions"] = sorted(TRANSITIONS[r["state"]])
    return 200, d


def _int_param(req: Request, name: str) -> int:
    v = req.params[name]
    if not v.isdigit() or len(v) > 18:
        raise APIError(400, "invalid_parameter", f"{name} must be an integer")
    return int(v)


def _fid(req: Request) -> int:
    try:
        return _int_param(req, "finding_id")
    except ValueError:
        raise APIError(400, "invalid_parameter", "finding id must be an integer")


def _lc(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except LifecycleError as e:
        status = {"not_found": 404, "invalid_transition": 409, "conflict": 409, "human_required": 403}.get(e.code, 422)
        raise APIError(status, e.code, str(e), e.details)


@route("POST", "/api/v1/findings/{finding_id}/triage", "agent", "Record triage with structured rationale",
       body={"applicability": "applicable | not-applicable",
             "rationale": "{checks: [{check, result, evidence}], conclusion}",
             "next_state": "optional target state (default: triaged)", "reason": "optional"})
def h_triage(app: App, req: Request):
    b = req.json
    need(b, "applicability", "rationale")
    return 200, _lc(app.findings().triage, req.actor, _fid(req), b["applicability"], b["rationale"],
                    b.get("next_state"), b.get("reason"))


@route("POST", "/api/v1/findings/{finding_id}/transition", "agent", "Change lifecycle state",
       body={"state": "target state", "reason": "required", "review_at": "YYYY-MM-DD (deferred/accepted-risk)",
             "force": "admin only: bypass the state machine (audited)"})
def h_transition(app: App, req: Request):
    b = req.json
    need(b, "state", "reason")
    return 200, _lc(app.findings().transition, req.actor, _fid(req), b["state"], b["reason"], b.get("review_at"),
                    bool(b.get("force")))


@route("POST", "/api/v1/findings/transition", "agent", "Bulk state change (e.g. a whole remediation unit)",
       body={"ids": "[finding ids]", "unit": "instead of ids: every finding of a briefing unit", "state": "",
             "reason": "", "review_at": ""})
def h_bulk_transition(app: App, req: Request):
    b = req.json
    need(b, "state", "reason")
    if ("ids" in b) == ("unit" in b):
        raise APIError(400, "invalid_value", "give exactly one of 'ids' or 'unit'")
    if "unit" in b:
        if not isinstance(b["unit"], str) or not b["unit"]:
            raise APIError(400, "invalid_value", "'unit' must be a unit id from the briefing")
        ids = briefing.unit_finding_ids(app.db, b["unit"])
        if ids is None:
            raise APIError(404, "not_found", "no open remediation unit with this id (it may have been handled)")
        b = dict(b, ids=ids)
        cap = MAX_UNIT_IDS
    else:
        cap = 5000
    if not isinstance(b["ids"], list):
        raise APIError(400, "invalid_value", "'ids' must be a list of finding ids")
    if len(b["ids"]) > cap:
        raise APIError(422, "too_many", f"at most {cap} ids per call")
    fs = app.findings()
    ok, failed = [], {}
    for fid in b["ids"]:
        if isinstance(fid, bool) or not (isinstance(fid, int) or (isinstance(fid, str) and fid.isdigit() and len(fid) <= 18)):
            failed[str(fid)[:40]] = {"code": "invalid_id", "message": "finding id must be an integer"}
            continue
        try:
            fs.transition(req.actor, int(fid), b["state"], b["reason"], b.get("review_at"), bool(b.get("force")),
                          answer=False)
            ok.append(fid)
        except LifecycleError as e:
            failed[str(fid)] = {"code": e.code, "message": str(e)}
    answered = fs.answer_escalations(req.actor) if ok else 0  # once for the batch, not per finding
    return 200, {"ok": ok, "failed": failed, "escalations_answered": answered}


@route("POST", "/api/v1/findings/{finding_id}/reopen", "agent", "Reopen; miss=true flags an earlier wrong decision",
       body={"reason": "required", "miss": "bool"})
def h_reopen(app: App, req: Request):
    b = req.json
    need(b, "reason")
    return 200, _lc(app.findings().reopen, req.actor, _fid(req), b["reason"], bool(b.get("miss")))


# --------------------------------------------------------------------------- mitigations / escalations

@route("GET", "/api/v1/mitigations", "read", "Mitigations (active by default)", params={"all": "bool"})
def h_mits(app: App, req: Request):
    where = [] if req.qbool("all") else ["active=1"]
    return 200, paginate(app.db, req, "SELECT * FROM mitigations", where, [],
                         transform=lambda r: dict(r, scope=loads(r["scope"], {}), active=bool(r["active"])))


@route("POST", "/api/v1/mitigations", "agent", "Record an exposure-modifying mitigation",
       body={"title": "", "kind": "feature-disabled|firewalled|input-blocked|config|other", "rationale": "required",
             "scope": "{vulns: [..]|'*', hosts: [..], labels: {..}, groups: [..], components: [keys or names]}",
             "effect": "not-exploitable | reduced", "severity_cap": "for reduced: low|medium|high",
             "review_at": "YYYY-MM-DD"})
def h_mit_add(app: App, req: Request):
    b = req.json
    need(b, "title", "kind", "rationale", "scope", "effect")
    m = _lc(app.findings().add_mitigation, req.actor, b["title"], b["kind"], b["rationale"], b["scope"], b["effect"],
            b.get("severity_cap"), b.get("review_at"))
    m["scope"] = loads(m["scope"], {})
    return 201, m


@route("POST", "/api/v1/mitigations/{mitigation_id}/retire", "agent", "Retire a mitigation (findings re-evaluated)",
       body={"reason": "required"})
def h_mit_retire(app: App, req: Request):
    need(req.json, "reason")
    m = _lc(app.findings().retire_mitigation, req.actor, _int_param(req, "mitigation_id"), req.json["reason"])
    m["scope"] = loads(m["scope"], {})
    return 200, m


@route("GET", "/api/v1/escalations", "read", "Escalations", params={"state": "open|cleared"})
def h_escs(app: App, req: Request):
    st = req.q("state")
    return 200, paginate(app.db, req, "SELECT * FROM escalations", ["state=?"] if st else [], [st] if st else [])


@route("POST", "/api/v1/escalations", "agent", "Raise an escalation to the human",
       body={"subject": "", "reason": "", "finding_id": "optional", "dedupe_key": "optional"})
def h_esc_add(app: App, req: Request):
    b = req.json
    need(b, "subject", "reason")
    return 201, app.findings().raise_escalation(req.actor, b["subject"], b["reason"], b.get("finding_id"), b.get("dedupe_key"))


@route("POST", "/api/v1/escalations/{escalation_id}/clear", "agent", "Clear an escalation", body={"reason": "required"})
def h_esc_clear(app: App, req: Request):
    need(req.json, "reason")
    return 200, _lc(app.findings().clear_escalation, req.actor, _int_param(req, "escalation_id"), req.json["reason"])


# --------------------------------------------------------------------------- policy / config

@route("GET", "/api/v1/policy", "read", "Current policy (stored document and the merged view with defaults)")
def h_policy(app: App, req: Request):
    return 200, {"stored": app.db.get_config("policy", {}) or {}, "effective_defaults": app.policy()["defaults"],
                 "drift": cfgmod.policy_drift(app.db)}


@route("PUT", "/api/v1/policy", "admin", "Replace the policy (human-owned); findings are re-prioritised",
       body={"policy": "policy document {defaults, groups, hosts}", "reason": "required"})
def h_policy_put(app: App, req: Request):
    b = req.json
    need(b, "policy", "reason")
    errs = validate_policy(b["policy"])
    if errs:
        raise APIError(422, "invalid_policy", "policy rejected", {"problems": errs})
    ver = app.db.set_config("policy", b["policy"], req.actor, b["reason"])
    n = Findings(app.db).reapply_mitigations(req.actor)
    return 200, {"version": ver, "findings_updated": n}


@route("GET", "/api/v1/policy/effective", "read", "Effective policy for one host", params={"host": "host id"})
def h_policy_eff(app: App, req: Request):
    if not req.q("host"):
        raise APIError(400, "missing_parameter", "'host' is required")
    return 200, effective_for_host(app.policy(), _host(app, req.q("host")))


@route("GET", "/api/v1/config", "admin", "Configuration as data (secrets redacted)")
def h_config(app: App, req: Request):
    return 200, redact(cfgmod.export(app.db))


@route("PUT", "/api/v1/config/{section}", "admin", "Replace one config section",
       body={"value": "section document", "reason": "required"})
def h_config_put(app: App, req: Request):
    sec = req.params["section"]
    if sec not in cfgmod.CONFIG_SECTIONS + ("aliases",):
        raise APIError(404, "not_found", f"unknown section '{sec}'", {"sections": list(cfgmod.CONFIG_SECTIONS) + ["aliases"]})
    need(req.json, "value", "reason")
    ver = app.db.set_config(sec, req.json["value"], req.actor, req.json["reason"])
    if sec == "aliases":
        cfgmod.install_aliases(app.db)
    return 200, {"section": sec, "version": ver}


# --------------------------------------------------------------------------- coverage, feeds, audit, export

@route("GET", "/api/v1/coverage", "read", "Coverage gaps: stale/missing inventory, unidentified components, unknown findings")
def h_coverage(app: App, req: Request):
    return 200, briefing.coverage(app.db)


@route("GET", "/api/v1/feeds", "read", "Advisory feed status")
def h_feeds(app: App, req: Request):
    eco = [dict(r) for r in app.db.q("SELECT * FROM ecosystem_stats ORDER BY ecosystem")]
    return 200, {"feeds": briefing.feed_health(app.db), "ecosystems": eco,
                 "counts": {"vulns": app.db.one("SELECT COUNT(*) FROM vulns")[0],
                            "advisories": app.db.one("SELECT COUNT(*) FROM advisories")[0]}}


@route("POST", "/api/v1/feeds/{name}/sync", "agent", "Sync one feed now (background)", body={"full": "bool"})
def h_feed_sync(app: App, req: Request):
    from ..cycle import full_config, sync_feeds
    name = req.params["name"]
    full = bool(req.json.get("full"))

    def run():
        logs: list = []
        res = sync_feeds(Database(app.db.path), full_config(app.db), app.workdir, only=[name], full=full, log=logs.append)
        app.bg[f"feed:{name}"] = {"finished_at": now(), "result": res, "log": logs[-30:]}
    # one feed sync at a time (concurrent syncs of a feed would race on feed_state)
    if not app.start_bg("feeds", run):
        raise APIError(409, "already_running", "a feed sync is already running; poll /api/v1/feeds")
    return 202, {"status": "started", "poll": "/api/v1/feeds"}


@route("GET", "/api/v1/audit", "read", "Append-only audit trail",
       params={"since_seq": "audit seq cursor", "object_type": "", "object_id": "", "actor": "", "action": ""})
def h_audit(app: App, req: Request):
    where, params = [], []
    for k in ("object_type", "object_id", "actor", "action"):
        if req.q(k):
            where.append(f"{k}=?"); params.append(req.q(k))
    if req.qint("since_seq") is not None:
        where.append("seq > ?"); params.append(req.qint("since_seq"))
    return 200, paginate(app.db, req, "SELECT * FROM audit", where, params, order="seq",
                         transform=lambda a: dict(a, before=loads(a["before"]), after=loads(a["after"]),
                                                  details=loads(a["details"])))


@route("GET", "/api/v1/export", "read", "Export inventory, findings, mitigations, escalations and policy as JSON",
       params={"audit": "bool: include the audit trail"})
def h_export(app: App, req: Request):
    from ..portability import export_all
    return 200, export_all(app.db, include_audit=bool(req.qbool("audit")))


@route("POST", "/api/v1/import", "admin", "Import a document produced by /export", body={"_": "export document"})
def h_import(app: App, req: Request):
    from ..portability import import_all
    try:
        return 200, import_all(app.db, req.json, req.actor)
    except (ValueError, KeyError, TypeError) as e:
        raise APIError(400, "invalid_import", f"not a valid export document: {type(e).__name__}: {str(e)[:120]}")


# --------------------------------------------------------------------------- HTTP plumbing

class Handler(BaseHTTPRequestHandler):
    server_version = "fleetvuln"
    sys_version = ""
    app: App = None  # type: ignore[assignment]
    max_body = 64 << 20          # authenticated requests
    max_anon_body = 16 << 10     # requests before/without authentication (login form)
    timeout = 30                 # socket timeout: slow or stalled clients are dropped
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):  # quieter, no request bodies
        pass

    def _send(self, status: int, body: Any, ctype: str = "application/json", headers: Optional[dict] = None):
        if isinstance(body, (dict, list)):
            data = json.dumps(body, default=str, indent=None if ctype == "application/json" else 2).encode()
        elif isinstance(body, str):
            data = body.encode()
        else:
            data = body
        self.send_response(status)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith(("text/", "application/json")) else ""))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if ctype.startswith("text/html"):
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                             "frame-ancestors 'none'; form-action 'self'")
            self.send_header("X-Frame-Options", "DENY")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _error(self, status: int, code: str, message: str, details: Any = None):
        self._send(status, {"error": {"code": code, "message": message, "details": details}})

    def _body(self, limit: Optional[int] = None) -> bytes:
        limit = self.max_body if limit is None else limit
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            raise APIError(411, "length_required", "chunked request bodies are not supported; send Content-Length")
        raw = (self.headers.get("Content-Length") or "0").strip()
        if not raw.isdigit() or len(raw) > 12:
            raise APIError(400, "invalid_content_length", "Content-Length must be a non-negative integer")
        n = int(raw)
        if n > limit:
            raise APIError(413, "too_large", f"request body exceeds {max(limit >> 10, 1)} KiB for this request")
        data = self.rfile.read(n) if n else b""
        if len(data) != n:
            raise APIError(400, "short_body", "request body shorter than Content-Length")
        return data

    def _dispatch(self, method: str):
        u = urlsplit(self.path)
        path = u.path.rstrip("/") or "/"
        try:
            if not path.startswith("/api/"):
                from ..ui.views import handle_ui
                return handle_ui(self, method, path, parse_qs(u.query))
            match = None
            allowed = []
            for r in ROUTES:
                m = r["rx"].match(path)
                if m:
                    if r["method"] == method:
                        match = (r, m.groupdict())
                        break
                    allowed.append(r["method"])
            if match is None:
                if allowed:
                    raise APIError(405, "method_not_allowed", f"{method} not allowed", {"allowed": allowed})
                raise APIError(404, "not_found", f"no route for {path}", {"hint": "GET /api/v1/openapi.json"})
            r, params = match
            actor = None
            if r["scope"]:
                hdr = self.headers.get("Authorization", "")
                tok = hdr[7:].strip() if hdr.lower().startswith("bearer ") else None
                actor = auth.authenticate(self.app.db, tok)
                if actor is None:
                    raise APIError(401, "unauthorized", "missing or invalid bearer token")
                if r["scope"] not in actor.scopes:
                    raise APIError(403, "forbidden", f"scope '{r['scope']}' required", {"granted": sorted(actor.scopes)})
            # the body is read only after authentication: anonymous clients cannot make the server buffer data
            body = self._body() if actor else self._body(self.max_anon_body)
            req = Request(method, path, parse_qs(u.query), self.headers, body, params, actor)
            idem = self.headers.get("Idempotency-Key") if method in ("POST", "PUT", "DELETE") and actor else None
            if idem is not None and (len(idem) > 200 or not idem.isprintable()):
                raise APIError(400, "invalid_idempotency_key", "Idempotency-Key must be printable, at most 200 chars")
            rh = hashlib.sha256(method.encode() + self.path.encode() + b"\0" + body).hexdigest()
            if idem:
                # reserve the key atomically (status 0 = in progress) so a retry that arrives while the first
                # request still runs cannot execute the handler a second time
                with self.app.db.tx() as c:
                    prev = c.execute("SELECT * FROM idempotency WHERE key=? AND token_id=?",
                                     (idem, actor.token_id)).fetchone()
                    if prev is not None and prev["status"] == 0 and prev["created_at"] < _days_ago(0, minutes=15):
                        # abandoned reservation (server stopped mid-request): the request never completed
                        c.execute("DELETE FROM idempotency WHERE key=? AND token_id=?", (idem, actor.token_id))
                        prev = None
                    if prev is None:
                        c.execute("DELETE FROM idempotency WHERE created_at < ?", (_days_ago(IDEMPOTENCY_DAYS),))
                        c.execute("INSERT INTO idempotency(key, token_id, request_hash, status, response, created_at)"
                                  " VALUES (?,?,?,0,'null',?)", (idem, actor.token_id, rh, now()))
                if prev is not None:
                    if prev["request_hash"] != rh:
                        raise APIError(409, "idempotency_conflict", "Idempotency-Key reused with a different request")
                    if prev["status"] == 0:
                        raise APIError(409, "idempotency_in_progress",
                                       "a request with this Idempotency-Key is still running; retry later",
                                       {"retry_after_seconds": 5})
                    return self._send(prev["status"], json.loads(prev["response"]), headers={"Idempotent-Replay": "true"})
            try:
                status, out = r["fn"](self.app, req)
            except BaseException:
                if idem:  # failed: release the reservation so the client can retry with the same key
                    with self.app.db.tx() as c:
                        c.execute("DELETE FROM idempotency WHERE key=? AND token_id=? AND status=0", (idem, actor.token_id))
                raise
            if idem:
                with self.app.db.tx() as c:
                    if status < 500:
                        c.execute("UPDATE idempotency SET status=?, response=? WHERE key=? AND token_id=?",
                                  (status, dumps(out), idem, actor.token_id))
                    else:
                        c.execute("DELETE FROM idempotency WHERE key=? AND token_id=?", (idem, actor.token_id))
            self._send(status, out)
        except APIError as e:
            self._error(e.status, e.code, e.message, e.details)
        except (sqlite3.InterfaceError, sqlite3.ProgrammingError, TypeError, KeyError, AttributeError, OverflowError,
                ValueError):
            # a JSON value of the wrong type reached code that expected another one -- or a server bug:
            # answer 400 but keep the traceback in the server log so bugs are not hidden
            ref = hashlib.sha256(f"{time.time()}{id(self)}".encode()).hexdigest()[:12]
            print(f"invalid_value ref={ref}", file=sys.stderr)
            traceback.print_exc()
            self._error(400, "invalid_value", "a request field has the wrong type or is missing", {"ref": ref})
        except Exception:  # pragma: no cover
            ref = hashlib.sha256(f"{time.time()}{id(self)}".encode()).hexdigest()[:12]
            print(f"internal error ref={ref}", file=sys.stderr)
            traceback.print_exc()
            self._error(500, "internal_error", "internal error (details are in the server log)", {"ref": ref})

    def do_GET(self):
        self._dispatch("GET")

    def do_HEAD(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_PUT(self):
        self._dispatch("PUT")

    def do_DELETE(self):
        self._dispatch("DELETE")


IDEMPOTENCY_DAYS = 7


def _days_ago(days: int, minutes: int = 0) -> str:
    from datetime import timedelta
    return (datetime.now(timezone.utc) - timedelta(days=days, minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """Caps concurrent connections so a flood of (slow) clients cannot exhaust threads and memory."""
    max_connections = 64

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._slots = threading.BoundedSemaphore(self.max_connections)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            try:
                request.sendall(b"HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\nRetry-After: 5\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def make_server(db: Database, workdir: str, listen: str = "127.0.0.1:8470", ui: bool = True,
                tls_cert: str = "", tls_key: str = "", max_body_mb: int = 64) -> ThreadingHTTPServer:
    host, _, port = listen.rpartition(":")
    app = App(db, workdir)
    handler = type("BoundHandler", (Handler,), {"app": app, "max_body": max_body_mb << 20})
    handler.ui_enabled = ui  # type: ignore[attr-defined]
    srv = BoundedThreadingHTTPServer((host.strip("[]") or "127.0.0.1", int(port)), handler)
    srv.daemon_threads = True
    if tls_cert:
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(tls_cert, tls_key or None)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv
