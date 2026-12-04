"""Read-mostly oversight UI for the human (R-UI-*).

Server-rendered HTML, no JavaScript, no external assets.  Login with any API
token that has the ``read`` scope; overriding triage needs ``agent`` (and
forced transitions / policy edits need ``admin``).  The UI is optional: the
API is complete without it (R-UI-5).
"""
from __future__ import annotations

import hmac
import json
import secrets
import time
from html import escape
from typing import Any, Optional
from urllib.parse import parse_qs, quote, urlencode

from .. import auth, briefing, config as cfgmod
from ..db import Actor, loads
from ..findings import OPEN_STATES, TRANSITIONS, Findings, LifecycleError, finding_dict
from ..inventory import host_is_stale
from ..policy import effective_for_host, load_policy, validate_policy

SESSION_TTL = 8 * 3600
CSS = """
body{font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;color:#1d2330;background:#f6f7f9}
header{background:#1d2330;color:#fff;padding:10px 20px;display:flex;gap:18px;align-items:center}
header a{color:#cfd6e4;text-decoration:none}header a:hover{color:#fff}header b{margin-right:12px}
main{padding:18px 22px;max-width:1400px}h1{font-size:20px;margin:6px 0 14px}h2{font-size:16px;margin:22px 0 8px}
table{border-collapse:collapse;width:100%;background:#fff;border:1px solid #dde1e8}
th,td{text-align:left;padding:5px 8px;border-bottom:1px solid #eceef2;vertical-align:top}th{background:#f0f2f5;font-weight:600}
.cards{display:flex;gap:12px;flex-wrap:wrap}.card{background:#fff;border:1px solid #dde1e8;padding:10px 14px;min-width:120px}
.card .n{font-size:22px;font-weight:600}.muted{color:#6b7385}.pill{display:inline-block;padding:0 7px;border-radius:9px;font-size:12px;background:#e8ebf0}
.P1{background:#ffd5d5}.P2{background:#ffe7c7}.P3{background:#fff6c2}.P4{background:#e6f0ff}
.affected{color:#a40000;font-weight:600}.possibly-affected{color:#9a5b00}.unknown{color:#5d3aa0;font-weight:600}.not-affected{color:#2c7a2c}
.warn{background:#fff4e5;border:1px solid #f1c27d;padding:8px 12px;margin:8px 0}.ok{color:#2c7a2c}
pre{background:#fff;border:1px solid #dde1e8;padding:8px;overflow:auto;max-height:420px}form.inline{display:inline}
input,select,textarea{font:inherit}textarea{width:100%;height:340px;font-family:monospace}
a{color:#1d4ed8}
"""


def _sess_cookie(handler) -> Optional[str]:
    c = handler.headers.get("Cookie", "")
    for part in c.split(";"):
        k, _, v = part.strip().partition("=")
        if k == "fv_session":
            return v
    return None


def _actor(handler) -> Optional[Actor]:
    db = handler.app.db
    v = _sess_cookie(handler)
    if not v:
        return None
    try:
        tid, exp, nonce, sig = v.split(".")
        if int(exp) < time.time():
            return None
        if not hmac.compare_digest(sig, auth.sign(db, f"{tid}.{exp}.{nonce}")):
            return None
    except ValueError:
        return None
    if db.one("SELECT 1 FROM revoked_sessions WHERE nonce=?", (nonce,)):
        return None  # signed out
    r = db.one("SELECT * FROM tokens WHERE id=? AND revoked_at IS NULL", (tid,))
    if r is None:
        return None
    granted: set = set()
    for s in r["scopes"].split(","):
        granted |= auth.IMPLIES.get(s, set())
    return Actor(r["name"], r["actor_kind"], granted, r["id"])


def _csrf(handler, actor: Actor) -> str:
    return auth.sign(handler.app.db, f"csrf.{actor.token_id}")


def page(title: str, body: str, actor: Optional[Actor]) -> str:
    nav = ""
    if actor:
        nav = ("<a href='/ui'>Posture</a><a href='/ui/hosts'>Monitored</a><a href='/ui/findings?open=1'>Findings</a>"
               "<a href='/ui/coverage'>Coverage gaps</a><a href='/ui/policy'>Policy</a><a href='/ui/audit'>Audit</a>"
               f"<span class='muted' style='margin-left:auto'>{escape(actor.name)} ({escape(actor.kind)})</span>"
               "<a href='/ui/logout'>logout</a>")
    return (f"<!doctype html><html><head><meta charset='utf-8'><title>{escape(title)} · fleetvuln</title>"
            f"<style>{CSS}</style></head><body><header><b>fleetvuln</b>{nav}</header><main>{body}</main></body></html>")


def table(headers: list[str], rows: list[list[str]]) -> str:
    h = "".join(f"<th>{escape(x)}</th>" for x in headers)
    b = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><tr>{h}</tr>{b or '<tr><td colspan=99 class=muted>none</td></tr>'}</table>"


def e(v: Any) -> str:
    return escape("" if v is None else str(v))


def pill(v: Any, cls: str = "") -> str:
    return f"<span class='pill {e(cls or v)}'>{e(v)}</span>"


def handle_ui(handler, method: str, path: str, query: dict) -> None:
    if not getattr(handler, "ui_enabled", True):
        return handler._error(404, "not_found", "UI disabled; use the API (/api/v1/openapi.json)")
    if path in ("/", ""):
        return handler._send(302, "", "text/plain", {"Location": "/ui"})
    if path == "/ui/login":
        return _login(handler, method)
    if path == "/ui/logout":
        v = _sess_cookie(handler) or ""
        parts = v.split(".")
        if len(parts) == 4 and _actor(handler) is not None:
            with handler.app.db.tx() as c:  # server-side sign-out: the cookie stops working even if replayed
                c.execute("INSERT OR IGNORE INTO revoked_sessions(nonce, expires) VALUES (?,?)", (parts[2], int(parts[1])))
                c.execute("DELETE FROM revoked_sessions WHERE expires < ?", (int(time.time()),))
        return handler._send(302, "", "text/plain", {"Location": "/ui/login",
                                                     "Set-Cookie": "fv_session=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict"})
    actor = _actor(handler)
    if actor is None or "read" not in actor.scopes:
        return handler._send(302, "", "text/plain", {"Location": "/ui/login"})
    form: dict = {}
    if method == "POST":
        origin = handler.headers.get("Origin")
        host = handler.headers.get("Host", "")
        if origin and origin.split("://", 1)[-1] != host:
            return handler._error(403, "csrf", "cross-origin form post refused")
        form = {k: v[0] for k, v in parse_qs(handler._body(1 << 20).decode("utf-8", "replace")).items()}
        if not hmac.compare_digest(form.get("csrf", ""), _csrf(handler, actor)):
            return handler._error(403, "csrf", "invalid form token")
    q = {k: v[0] for k, v in query.items()}
    routes = {"/ui": dashboard, "/ui/hosts": hosts, "/ui/findings": findings_list, "/ui/coverage": coverage,
              "/ui/policy": policy, "/ui/audit": audit}
    try:
        if path in routes:
            title, body = routes[path](handler, actor, q, form)
        elif path.startswith("/ui/hosts/"):
            title, body = host_detail(handler, actor, path[len("/ui/hosts/"):], q, form)
        elif path.startswith("/ui/findings/"):
            fid = path[len("/ui/findings/"):]
            if not fid.isdigit() or len(fid) > 18:
                return handler._error(404, "not_found", "no such finding")
            title, body = finding_detail(handler, actor, int(fid), q, form)
        else:
            return handler._error(404, "not_found", "no such page")
    except _Redirect as r:
        return handler._send(303, "", "text/plain", {"Location": r.to})
    handler._send(200, page(title, body, actor), "text/html")


class _Redirect(Exception):
    def __init__(self, to: str):
        self.to = to


def _login(handler, method: str) -> None:
    err = ""
    if method == "POST":
        origin = handler.headers.get("Origin")
        if origin and origin.split("://", 1)[-1] != handler.headers.get("Host", ""):
            return handler._error(403, "csrf", "cross-origin sign-in refused")  # login CSRF
        form = {k: v[0] for k, v in parse_qs(handler._body(handler.max_anon_body).decode("utf-8", "replace")).items()}
        actor = auth.authenticate(handler.app.db, form.get("token", "").strip())
        if actor and "read" in actor.scopes:
            exp = int(time.time()) + SESSION_TTL
            val = f"{actor.token_id}.{exp}.{secrets.token_hex(16)}"
            secure = "; Secure" if handler.headers.get("X-Forwarded-Proto") == "https" or getattr(
                handler.server, "socket", None).__class__.__name__ == "SSLSocket" else ""
            cookie = f"fv_session={val}.{auth.sign(handler.app.db, val)}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL}{secure}"
            return handler._send(303, "", "text/plain", {"Location": "/ui", "Set-Cookie": cookie})
        err = "<p class='warn'>Invalid token or missing 'read' scope.</p>"
    body = (f"<h1>Sign in</h1>{err}<form method='post'><p>API token (human tokens are created with "
            "<code>fleetvuln token create NAME --scopes admin --kind human</code>):</p>"
            "<input type='password' name='token' size='60' autofocus> <button>Sign in</button></form>")
    handler._send(200, page("Sign in", body, None), "text/html")


# --------------------------------------------------------------------------- pages

def dashboard(handler, actor, q, form):
    db = handler.app.db
    b = briefing.build(db, since=None, limit=15)
    s = b["summary"]
    open_by = s["open_by_priority"]
    tot = lambda p: sum((open_by.get(p) or {}).values())
    cards = "".join(f"<div class='card'><div class='n'>{n}</div><div class='muted'>{e(l)}</div></div>" for l, n in [
        ("hosts monitored", s["hosts"]), ("P1 open", tot("P1")), ("P2 open", tot("P2")), ("P3 open", tot("P3")),
        ("P4 open", tot("P4")), ("below threshold", tot("below-threshold")), ("decisions needed", f"{s['needs_decision']} ({s.get('needs_decision_findings', 0)} findings)"),
        ("open escalations", s["open_escalations"]), ("review due", s["review_due"]), ("recorded misses", s["misses_recorded"])])
    gaps = b["coverage_gaps"]
    gap_line = ", ".join(f"{k.replace('_', ' ')}: {v}" for k, v in gaps.items() if v)
    warn = f"<div class='warn'><b>Coverage gaps</b> — {e(gap_line)} · <a href='/ui/coverage'>details</a></div>" if gap_line else \
        "<p class='ok'>No coverage gaps.</p>"
    if b["policy_drift"]:
        warn += f"<div class='warn'>{e(b['policy_drift'])}</div>"
    units = table(["prio", "action", "target", "to", "vulns", "hosts", "severity", "KEV", ""], [
        [pill(u["priority"]), e(u["action"]), e(u["target"]), e(u["to"] or "—"), str(u["vuln_count"]),
         e(", ".join(u["hosts"][:6]) + (" …" if len(u["hosts"]) > 6 else "")), e(u["max_severity"]), "yes" if u["kev"] else "",
         f"<a href='/ui/findings?ids={','.join(map(str, u['finding_ids'][:200]))}'>findings</a>"] for u in b["needs_decision"]])
    esc = table(["#", "subject", "reason", "raised by", "since"], [
        [str(x["id"]), e(x["subject"]), e(x["reason"]), e(x["raised_by"]), e(x["created_at"])] for x in b["escalations"]])
    feeds = table(["source", "status", "last success", "age h", "error"], [
        [e(f["source"]), e(f["status"]), e(f["last_success"]), e(f["age_hours"]), e(f["error"] or "")] for f in b["feed_health"]])
    lc = b["last_cycle"]
    last = f"<p class='muted'>Last cycle: #{lc['id']} {e(lc['status'])} at {e(lc['finished_at'] or lc['started_at'])}</p>" if lc else \
        "<p class='warn'>No cycle has run yet.</p>"
    body = (f"<h1>Current posture</h1>{last}<div class='cards'>{cards}</div>{warn}"
            f"<h2>Needs a decision (grouped by remediation)</h2>{units}<h2>Open escalations</h2>{esc}"
            f"<h2>Advisory feeds</h2>{feeds}")
    return "Posture", body


def hosts(handler, actor, q, form):
    db = handler.app.db
    pol = load_policy(db)
    sd = int(pol["defaults"].get("stale_inventory_days", 7))
    rows = []
    for h in db.q("SELECT * FROM hosts ORDER BY id"):
        cnt = {r["class"]: r["n"] for r in db.q("SELECT class, COUNT(*) n FROM components WHERE host_id=? GROUP BY class", (h["id"],))}
        opened = db.one("SELECT COUNT(*) FROM findings WHERE host_id=? AND state IN (%s) AND priority<>'below-threshold'"
                        % ",".join("?" * len(OPEN_STATES)), (h["id"], *OPEN_STATES))[0]
        eff = effective_for_host(pol, h)
        stale = host_is_stale(h, sd)
        rows.append([f"<a href='/ui/hosts/{quote(h['id'])}'>{e(h['id'])}</a>", e(h["os_pretty"] or f"{h['os_id'] or '?'} {h['os_version'] or ''}"),
                     "<b class='unknown'>EOL</b>" if h["eol"] else "", e(", ".join(f"{k}={v}" for k, v in loads(h["labels"], {}).items())),
                     e(", ".join(loads(h["groups_"], []))), str(cnt.get("package", 0)), str(cnt.get("source-build", 0) + cnt.get("firmware", 0)),
                     e((loads(h["reachability"], {}) or {}).get("method", "push/manifest")),
                     ("<span class='unknown'>stale</span> " if stale else "") + e(h["last_inventory_at"] or "never"),
                     e(eff.get("min_severity")), str(opened)])
    body = ("<h1>What is monitored, and why</h1><p class='muted'>Each host's labels and groups select the policy that applies "
            "(threshold column). Source-built components are checked against upstream data; packages against the "
            "distribution's own fixed versions.</p>" +
            table(["host", "OS", "", "labels", "groups", "packages", "source builds", "collection", "last inventory",
                   "threshold", "open ≥ threshold"], rows))
    return "Monitored", body


def host_detail(handler, actor, hid, q, form):
    db = handler.app.db
    from urllib.parse import unquote
    hid = unquote(hid)
    h = db.one("SELECT * FROM hosts WHERE id=?", (hid,))
    if h is None:
        return "Not found", "<p>Host not found.</p>"
    facts = loads(h["facts"], {})
    from ..correlate.engine import Correlator
    ctx = Correlator(db, load_policy(db)).host_context(h)
    info = table(["field", "value"], [[e(k), e(v)] for k, v in [
        ("OS", h["os_pretty"] or f"{h['os_id']} {h['os_version']}"), ("end of life", h["eol"]),
        ("advisory ecosystems", ", ".join(ctx.ecosystems) or "NONE (upstream comparison only)"),
        ("lineage data", ctx.lineage), ("kernel (running)", h["kernel_release"]),
        ("reboot pending", json.dumps(facts.get("reboot_pending")) if facts.get("reboot_pending") else ""),
        ("labels", json.dumps(loads(h["labels"], {}))), ("groups", ", ".join(loads(h["groups_"], []))),
        ("reachability", json.dumps(loads(h["reachability"], {}))), ("last inventory", h["last_inventory_at"]),
        ("last collect error", h["last_collect_error"]), ("collector warnings", "; ".join(map(str, facts.get("collector_warnings") or [])))]])
    sb = table(["class", "name", "version", "path", "identity (cpe)", "detected by"], [
        [e(c["class"]), e(c["name"]), e(c["version"]), e(c["path"]), e(c["cpe"] or "— unidentified"), e(c["detection"])]
        for c in db.q("SELECT * FROM components WHERE host_id=? AND class<>'package' ORDER BY class, name", (hid,))])
    fl = _findings_table(db.q("SELECT f.*, v.kev FROM findings f LEFT JOIN vulns v ON v.id=f.vuln_id WHERE f.host_id=? "
                              "AND f.state IN (%s) ORDER BY CASE f.priority WHEN 'P1' THEN 1 WHEN 'P2' THEN 2 WHEN 'P3' THEN 3 "
                              "WHEN 'P4' THEN 4 ELSE 9 END, f.id LIMIT 500" % ",".join("?" * len(OPEN_STATES)), (hid, *OPEN_STATES)))
    body = f"<h1>Host {e(hid)}</h1>{info}<h2>Non-package components (source builds, kernel, firmware, deps)</h2>{sb}<h2>Open findings</h2>{fl}"
    return hid, body


def _findings_table(rows) -> str:
    return table(["#", "prio", "vuln", "host", "component", "verdict", "state", "sev / eff", "fix", "miss"], [
        [f"<a href='/ui/findings/{r['id']}'>{r['id']}</a>", pill(r["priority"]), e(r["vuln_id"]) + (" <b>KEV</b>" if r["kev"] else ""),
         e(r["host_id"]), e(r["component_key"]), f"<span class='{e(r['verdict'])}'>{e(r['verdict'])}</span>",
         e(r["state"]) + (f" ({e(r['applicability'])})" if r["applicability"] else ""),
         f"{e(r['severity'])} / {e(r['effective_severity'])}", e(r["fix_version"] or ""), "MISS" if r["miss"] else ""] for r in rows])


def findings_list(handler, actor, q, form):
    db = handler.app.db
    where, params = [], []
    if q.get("ids"):
        ids = [int(x) for x in q["ids"].split(",") if x.isdigit()][:500]
        where.append(f"f.id IN ({','.join('?' * len(ids))})"); params += ids
    if q.get("open"):
        where.append(f"f.state IN ({','.join('?' * len(OPEN_STATES))})"); params += list(OPEN_STATES)
    for k in ("state", "verdict", "priority", "host_id", "vuln_id"):
        if q.get(k):
            where.append(f"f.{k}=?"); params.append(q[k])
    if q.get("miss"):
        where.append("f.miss=1")
    sql = ("SELECT f.*, v.kev FROM findings f LEFT JOIN vulns v ON v.id=f.vuln_id" + (" WHERE " + " AND ".join(where) if where else "")
           + " ORDER BY CASE f.priority WHEN 'P1' THEN 1 WHEN 'P2' THEN 2 WHEN 'P3' THEN 3 WHEN 'P4' THEN 4 ELSE 9 END, f.id LIMIT 1000")
    filt = ("<form method='get'>" + "".join(
        f"{k} <select name='{k}'><option></option>" + "".join(f"<option {'selected' if q.get(k) == o else ''}>{o}</option>" for o in opts) + "</select> "
        for k, opts in (("priority", ["P1", "P2", "P3", "P4", "below-threshold"]),
                        ("verdict", ["affected", "possibly-affected", "unknown", "not-affected"]),
                        ("state", list(TRANSITIONS)))) +
            f"<label><input type='checkbox' name='open' value='1' {'checked' if q.get('open') else ''}> open only</label> "
            f"<label><input type='checkbox' name='miss' value='1' {'checked' if q.get('miss') else ''}> misses</label> <button>filter</button></form>")
    return "Findings", f"<h1>Findings</h1>{filt}<br>{_findings_table(db.q(sql, params))}"


def finding_detail(handler, actor, fid, q, form):
    db = handler.app.db
    fs = Findings(db)
    msg = ""
    if form:
        try:
            if "agent" not in actor.scopes:
                raise LifecycleError("forbidden", "agent or admin scope required to change findings")
            if form.get("op") == "transition":
                fs.transition(actor, fid, form["state"], form.get("reason", ""), form.get("review_at") or None,
                              force=bool(form.get("force")))
            elif form.get("op") == "reopen":
                fs.reopen(actor, fid, form.get("reason", ""), miss=bool(form.get("miss")))
            elif form.get("op") == "triage":
                fs.triage(actor, fid, form["applicability"], {"checks": [{"check": "human review", "result": form["applicability"],
                                                                         "evidence": form.get("evidence", "")}],
                                                             "conclusion": form.get("reason", "")}, reason=form.get("reason"))
            raise _Redirect(f"/ui/findings/{fid}")
        except LifecycleError as ex:
            msg = f"<div class='warn'>{e(ex)}</div>"
    f = db.one("SELECT f.*, v.summary, v.kev, v.cvss_score, v.cvss_vector, v.epss FROM findings f LEFT JOIN vulns v ON v.id=f.vuln_id WHERE f.id=?", (fid,))
    if f is None:
        return "Not found", "<p>Finding not found.</p>"
    d = finding_dict(f)
    ex = d["explanation"] or {}
    checks = table(["check", "result", "evidence"], [[e(c.get("check")), e(c.get("result")), e(c.get("evidence"))] for c in ex.get("checks", [])])
    evid = table(["advisory", "ecosystem", "package", "ranges", "result"], [
        [e(x.get("advisory") or x.get("source")), e(x.get("ecosystem")), e(x.get("package") or x.get("matched")),
         e("; ".join(x.get("ranges", [])) if x.get("ranges") else x.get("excerpt", "")), e(x.get("result", ""))] for x in ex.get("evidence", [])])
    notes = "".join(f"<li>{e(n)}</li>" for n in ex.get("notes", []))
    rat = d.get("rationale")
    rat_html = (table(["check", "result", "evidence"], [[e(c.get("check")), e(c.get("result")), e(c.get("evidence"))] for c in rat.get("checks", [])])
                + f"<p><b>Conclusion:</b> {e(rat.get('conclusion'))}</p>") if rat else "<p class='muted'>Not triaged yet.</p>"
    hist = table(["when", "who", "kind", "action", "from → to", "reason"], [
        [e(a["ts"]), e(a["actor"]), e(a["actor_kind"]), e(a["action"]), e(f"{a['before'] or ''} → {a['after'] or ''}"), e(a["reason"])]
        for a in db.q("SELECT * FROM audit WHERE object_type='finding' AND object_id=? ORDER BY seq", (str(fid),))])
    controls = ""
    if "agent" in actor.scopes:
        csrf = _csrf(handler, actor)
        opts = "".join(f"<option>{s}</option>" for s in sorted(TRANSITIONS[f["state"]]))
        force = "<label><input type='checkbox' name='force' value='1'> force (admin, audited)</label>" if "admin" in actor.scopes else ""
        all_opts = "".join(f"<option>{s}</option>" for s in TRANSITIONS) if "admin" in actor.scopes else opts
        controls = (f"<h2>Override (human oversight)</h2>"
                    f"<form method='post'><input type='hidden' name='csrf' value='{csrf}'><input type='hidden' name='op' value='triage'>"
                    "Applicability <select name='applicability'><option>applicable</option><option>not-applicable</option></select> "
                    "evidence <input name='evidence' size='40'> reason <input name='reason' size='40' required> <button>record triage</button></form><br>"
                    f"<form method='post'><input type='hidden' name='csrf' value='{csrf}'><input type='hidden' name='op' value='transition'>"
                    f"State <select name='state'>{all_opts}</select> reason <input name='reason' size='50' required> "
                    f"review date <input name='review_at' size='10' placeholder='YYYY-MM-DD'> {force} <button>change state</button></form><br>"
                    f"<form method='post'><input type='hidden' name='csrf' value='{csrf}'><input type='hidden' name='op' value='reopen'>"
                    "Reopen: reason <input name='reason' size='50' required> <label><input type='checkbox' name='miss' value='1'> this was a miss</label> "
                    "<button>reopen</button></form>")
    body = (f"<h1>Finding #{fid}: {e(f['vuln_id'])} on {e(f['host_id'])}</h1>{msg}"
            f"<p>{pill(f['priority'])} <span class='{e(f['verdict'])}'>{e(f['verdict'])}</span> · state <b>{e(f['state'])}</b>"
            f"{' · <b>MISS</b>' if f['miss'] else ''} · severity {e(f['severity'])} → effective {e(f['effective_severity'])}"
            f" · CVSS {e(f['cvss_score'])} · EPSS {e(f['epss'])} {'· <b>KEV</b>' if f['kev'] else ''}</p>"
            f"<p class='muted'>{e(f['summary'])}</p>"
            f"<h2>Why: {e(ex.get('rule'))} <span class='muted'>({e(ex.get('strategy'))}, confidence {e(ex.get('confidence'))})</span></h2>"
            f"{checks}<ul>{notes}</ul><h2>Evidence</h2>{evid}"
            f"<h2>Remediation</h2><pre>{e(json.dumps(d.get('remediation'), indent=2))}</pre>"
            f"<h2>Triage rationale</h2>{rat_html}<h2>Audit trail</h2>{hist}{controls}")
    return f"#{fid}", body


def coverage(handler, actor, q, form):
    cov = briefing.coverage(handler.app.db)
    parts = ["<h1>Coverage gaps</h1><p class='muted'>“We didn't know” must never look like “not affected”. "
             "Everything here limits what the verdicts can be trusted for.</p>"]
    for k, v in cov.items():
        if not v:
            continue
        parts.append(f"<h2>{e(k.replace('_', ' '))}</h2>")
        if isinstance(v, list):
            if v and isinstance(v[0], dict):
                keys = list(v[0].keys())
                parts.append(table(keys, [[e(json.dumps(x.get(kk)) if isinstance(x.get(kk), (dict, list)) else x.get(kk)) for kk in keys] for x in v]))
            else:
                parts.append(f"<p>{e(', '.join(map(str, v)))}</p>")
        elif isinstance(v, dict):
            parts.append(table(["host", "detail"], [[e(kk), e(json.dumps(vv))] for kk, vv in v.items()]))
        else:
            parts.append(f"<p>{e(v)}</p>")
    if len(parts) == 1:
        parts.append("<p class='ok'>No gaps.</p>")
    return "Coverage", "".join(parts)


def policy(handler, actor, q, form):
    db = handler.app.db
    msg = ""
    if form:
        if "admin" not in actor.scopes:
            msg = "<div class='warn'>admin scope required to change policy</div>"
        else:
            try:
                doc = json.loads(form.get("policy", ""))
                errs = validate_policy(doc)
                if errs:
                    msg = "<div class='warn'>" + "<br>".join(e(x) for x in errs) + "</div>"
                elif not form.get("reason"):
                    msg = "<div class='warn'>a reason is required</div>"
                else:
                    db.set_config("policy", doc, actor, form["reason"])
                    Findings(db).reapply_mitigations(actor)
                    raise _Redirect("/ui/policy")
            except ValueError as ex:
                msg = f"<div class='warn'>invalid JSON: {e(ex)}</div>"
    stored = db.get_config("policy", {}) or {}
    drift = cfgmod.policy_drift(db)
    eff = load_policy(db)["defaults"]
    body = f"<h1>Policy</h1>{msg}" + (f"<div class='warn'>{e(drift)}</div>" if drift else "")
    body += ("<p class='muted'>The human owns policy; the agent only applies it. Effective defaults (stored policy merged "
             "over built-in defaults):</p>" + f"<pre>{e(json.dumps(eff, indent=2))}</pre>")
    if "admin" in actor.scopes:
        body += (f"<h2>Edit stored policy</h2><form method='post'><input type='hidden' name='csrf' value='{_csrf(handler, actor)}'>"
                 f"<textarea name='policy'>{e(json.dumps(stored, indent=2))}</textarea><br>reason <input name='reason' size='60' required> "
                 "<button>save</button></form>")
    else:
        body += f"<h2>Stored policy</h2><pre>{e(json.dumps(stored, indent=2))}</pre>"
    return "Policy", body


def audit(handler, actor, q, form):
    rows = handler.app.db.q("SELECT * FROM audit ORDER BY seq DESC LIMIT 300")
    return "Audit", "<h1>Audit trail (latest 300)</h1>" + table(["#", "when", "who", "kind", "action", "object", "reason"], [
        [str(a["seq"]), e(a["ts"]), e(a["actor"]), e(a["actor_kind"]), e(a["action"]),
         (f"<a href='/ui/findings/{e(a['object_id'])}'>finding {e(a['object_id'])}</a>" if a["object_type"] == "finding"
          else e(f"{a['object_type']} {a['object_id']}")), e(a["reason"])] for a in rows])
