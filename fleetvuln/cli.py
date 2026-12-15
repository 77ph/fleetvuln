"""Command line: setup, headless cycles (cron), collection, feeds, tokens,
config-as-data and inspection.  Every command prints JSON with ``--json``.

Data location: ``--home`` or ``$FLEETVULN_HOME`` (default ``./fleetvuln-data``).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from . import __version__
from .query import DIMENSIONS, FILTERS, QueryError, finding_stats, finding_where


def _home(args) -> str:
    return os.path.abspath(args.home or os.environ.get("FLEETVULN_HOME") or "fleetvuln-data")


def _db(args):
    from .config import install_aliases
    from .db import Database
    home = _home(args)
    os.makedirs(home, mode=0o700, exist_ok=True)
    db = Database(os.path.join(home, "fleetvuln.db"))
    install_aliases(db)
    return db


def _out(args, obj: Any, text: str = "") -> None:
    if getattr(args, "json", False) or not text:
        print(json.dumps(obj, indent=2, default=str))
    else:
        print(text)


def _log(args):
    if getattr(args, "quiet", False):
        return lambda *a, **k: None
    return lambda msg: print(msg, file=sys.stderr, flush=True)


def _human():
    from .db import Actor
    user = os.environ.get("SUDO_USER") or os.environ.get("USER") or "operator"
    return Actor(f"cli:{user}", "human", {"admin"})


# --------------------------------------------------------------------------- commands

def cmd_init(args):
    from . import auth, config
    db = _db(args)
    actor = _human()
    out: dict = {"home": _home(args)}
    if args.config:
        out["config"] = config.apply(db, config.read_file(args.config), actor, source=args.config)
    if not db.one("SELECT 1 FROM tokens WHERE revoked_at IS NULL"):
        out["tokens"] = {
            "admin (human)": auth.create_token(db, "admin", ["admin"], "human", actor),
            "agent (ai)": auth.create_token(db, "agent", ["agent"], "ai", actor),
        }
        out["note"] = "tokens are shown once; store them in your secret store"
    _out(args, out)


def cmd_serve(args):
    from . import config
    from .api.server import make_server
    db = _db(args)
    srv_cfg = config.get(db, "server")
    listen = args.listen or srv_cfg.get("listen", "127.0.0.1:8470")
    srv = make_server(db, _home(args), listen, ui=srv_cfg.get("ui", True) and not args.no_ui,
                      tls_cert=srv_cfg.get("tls_cert", ""), tls_key=srv_cfg.get("tls_key", ""),
                      max_body_mb=int(srv_cfg.get("max_body_mb", 64)))
    scheme = "https" if srv_cfg.get("tls_cert") else "http"
    print(f"fleetvuln {__version__} listening on {scheme}://{listen}  (API /api/v1, UI /ui)", file=sys.stderr)
    if not listen.startswith(("127.", "localhost", "[::1]")) and not srv_cfg.get("tls_cert"):
        print("WARNING: listening on a non-loopback address without TLS; put a TLS reverse proxy in front", file=sys.stderr)
    import signal
    import threading

    def _stop(signum, frame):  # SIGTERM (systemd stop) -> finish in-flight requests, then exit
        print(f"fleetvuln: signal {signum}, shutting down", file=sys.stderr)
        threading.Thread(target=srv.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, _stop)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


def cmd_cycle(args):
    from .cycle import run_cycle
    db = _db(args)
    res = run_cycle(db, _home(args), feeds=not args.no_feeds, collect=args.collect, log=_log(args))
    if not args.briefing:
        res.pop("briefing", None)
    _out(args, res)
    sys.exit(0 if res["status"] in ("ok", "skipped") else 1)


def cmd_feeds(args):
    from . import cycle
    from .feeds.base import Fetcher
    db = _db(args)
    if args.feeds_cmd == "sync":
        res = cycle.sync_feeds(db, cycle.full_config(db), _home(args), only=args.names or None, full=args.full, log=_log(args))
        _out(args, res)
    elif args.feeds_cmd == "status":
        from .briefing import feed_health
        _out(args, {"feeds": feed_health(db), "ecosystems": [dict(r) for r in db.q("SELECT * FROM ecosystem_stats ORDER BY ecosystem")],
                    "vulns": db.one("SELECT COUNT(*) FROM vulns")[0]})
    elif args.feeds_cmd == "import":
        from .feeds.extra import KEVSource
        from .feeds.nvd import NVDSource
        from .feeds.osv import OSVSource
        f = Fetcher(offline=True)
        if args.source == "osv":
            if args.path.endswith(".zip"):
                res = OSVSource(db, {}, f, _home(args)).import_zip(args.path, _log(args))
            else:
                import glob
                src = OSVSource(db, {}, f, _home(args))
                files = sorted(glob.glob(os.path.join(args.path, "*.json"))) if os.path.isdir(args.path) else [args.path]
                n = 0
                for p in files:
                    with open(p, encoding="utf-8") as fh:
                        n += src.import_record(json.load(fh))
                src.mark_families_synced()
                res = {"records": len(files), "changed": n}
        elif args.source == "nvd":
            res = NVDSource(db, {}, f, _home(args)).import_dir(args.path, _log(args))
        elif args.source == "kev":
            res = KEVSource(db, {}, f, _home(args)).import_data(json.load(open(args.path, encoding="utf-8")))
        elif args.source == "redhat-vex":
            from .feeds.redhat_vex import RedHatVEXSource
            res = RedHatVEXSource(db, {}, f, _home(args)).import_archive(
                args.path, _log(args), stream=sys.stdin.buffer if args.path == "-" else None)
        else:
            raise SystemExit(f"unknown source {args.source}")
        _out(args, res)


def cmd_collect(args):
    from .collect import collect_hosts, collector_script
    from .cycle import full_config
    from .db import SYSTEM
    from .inventory import ingest_text
    db = _db(args)
    actor = _human()
    if args.print_script:
        sys.stdout.write(collector_script())
        return
    if args.file:
        text = sys.stdin.read() if args.file == "-" else open(args.file, encoding="utf-8", errors="replace").read()
        _out(args, ingest_text(db, text, actor, host_id=args.host_id))
        return
    if args.ssh:
        from .collect import ssh_collect
        cfg = full_config(db)
        fake = {"id": args.host_id or args.ssh, "reachability": json.dumps({"method": "ssh", "target": args.ssh})}
        text = ssh_collect(fake, cfg["collect"])
        _out(args, ingest_text(db, text, actor, host_id=args.host_id))
        return
    if args.local:
        from .collect import local_collect
        text = local_collect({"reachability": "{}"}, {})
        _out(args, ingest_text(db, text, actor, host_id=args.host_id))
        return
    _out(args, collect_hosts(db, full_config(db), host_ids=args.hosts or None, actor=actor, log=_log(args)))


def cmd_correlate(args):
    from .correlate.runner import correlate
    db = _db(args)
    _out(args, correlate(db, since_seq=None, host_ids=args.hosts or None, log=_log(args)))


def cmd_briefing(args):
    from .briefing import build, compact
    db = _db(args)
    b = build(db, since=args.since, limit=args.limit)
    if args.json:
        return _out(args, compact(b) if args.compact else b)
    s = b["summary"]
    lines = [f"fleetvuln briefing (cursor {b['cursor']['since']} -> {b['cursor']['until']})",
             f"hosts: {s['hosts']}  decisions needed: {s['needs_decision']} ({s.get('needs_decision_findings', 0)} findings)  open escalations: {s['open_escalations']}"
             f"  review due: {s['review_due']}  new since cursor: {s['new_findings_since_cursor']}", ""]
    for u in b["needs_decision"]:
        lines.append(f"  {u['priority']:<4} {u['action']:<28} {str(u['target']):<24} -> {u['to'] or '?':<26} "
                     f"{u['vuln_count']:>4} vulns  {len(u['hosts'])} host(s): {', '.join(u['hosts'][:5])}"
                     + ("  KEV" if u["kev"] else ""))
    for name, t in (b.get("truncated") or {}).items():
        lines.append(f"  ... {t['total'] - t['listed']} more {name.replace('_', ' ')} not listed"
                     + (" (--limit 0: all)" if name == "needs_decision" else f" ({t['more']})"))
    gaps = {k: v for k, v in b["coverage_gaps"].items() if v}
    if gaps:
        lines += ["", "coverage gaps: " + ", ".join(f"{k}={v}" for k, v in gaps.items())]
    for f in b["feed_health"]:
        if f["stale"] or f["error"]:
            lines.append(f"feed {f['source']}: status={f['status']} last_success={f['last_success']} {f['error'] or ''}")
    if b["policy_drift"]:
        lines.append("policy drift: " + b["policy_drift"])
    print("\n".join(lines))


def cmd_explain(args):
    from .api.server import App, Request, h_explain
    db = _db(args)
    app = App(db, _home(args))
    req = Request("GET", "/", {"host": [args.host], "vuln": [args.vuln]}, {}, b"", {}, None)
    _out(args, h_explain(app, req)[1])


FINDING_COLUMNS = {"id": "f.id", "priority": "f.priority", "verdict": "f.verdict", "state": "f.state",
                   "host_id": "f.host_id", "vuln_id": "f.vuln_id", "component_key": "f.component_key",
                   "fix_version": "f.fix_version", "strategy": "f.strategy", "severity": "f.severity",
                   "effective_severity": "f.effective_severity", "applicability": "f.applicability",
                   "class": DIMENSIONS["class"], "weak_evidence": DIMENSIONS["weak_evidence"],
                   "distro_status": DIMENSIONS["distro_status"],
                   "via": DIMENSIONS["via"], "action": DIMENSIONS["action"], "kev": DIMENSIONS["kev"],
                   "summary": "v.summary", "seq": "f.seq"}
DEFAULT_COLUMNS = ("id", "priority", "verdict", "state", "host_id", "vuln_id", "component_key", "fix_version")


def _finding_filter_args(s) -> None:
    for k in FILTERS:
        s.add_argument(f"--{k.replace('_', '-')}", dest=f"f_{k}", metavar="V[,V]")
    s.add_argument("--open", action="store_true", help="open states only")
    s.add_argument("--closed", action="store_true", help="closed states only")
    s.add_argument("--kev", action="store_true", help="only advisories in CISA KEV")
    s.add_argument("--miss", action="store_true")
    s.add_argument("--component", help="substring of the component key")
    s.add_argument("--summary", help="substring of the advisory summary")
    s.add_argument("--label", action="append", default=[], help="key:value (repeatable)")


def _finding_where(args) -> tuple[list, list]:
    def get_list(name):
        if name == "label":
            return args.label
        v = getattr(args, f"f_{name}", None)
        return [x for x in v.split(",") if x] if v else []

    def get_bool(name):
        if name == "open":
            return True if args.open else (False if args.closed else None)
        return True if getattr(args, name, False) else None
    try:
        return finding_where(get_list, get_bool, lambda name: getattr(args, name, None))
    except QueryError as e:
        raise SystemExit(f"fleetvuln: {e}")


def cmd_findings(args):
    db = _db(args)
    cols = [c for c in (args.fields or "").split(",") if c] or list(DEFAULT_COLUMNS)
    bad = [c for c in cols if c not in FINDING_COLUMNS]
    if bad:
        raise SystemExit(f"fleetvuln: unknown field {bad[0]!r}; one of: {', '.join(FINDING_COLUMNS)}")
    where, params = _finding_where(args)
    sel = ", ".join(f"{FINDING_COLUMNS[c]} AS \"{c}\"" for c in cols)
    rows = db.q(f"SELECT {sel} FROM findings f LEFT JOIN vulns v ON v.id=f.vuln_id LEFT JOIN hosts h ON h.id=f.host_id"
                + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY f.id LIMIT ?", params + [args.limit])
    if args.json:
        return _out(args, [dict(r) for r in rows])
    if not args.fields:
        for r in rows:
            print(f"#{r['id']:<6} {r['priority'] or '':<15} {r['verdict']:<18} {r['state']:<14} {r['host_id']:<20} "
                  f"{r['vuln_id']:<18} {r['component_key']}  fix={r['fix_version'] or '-'}")
        return
    for r in rows:
        print("\t".join("" if r[c] is None else str(r[c]) for c in cols))


def cmd_stats(args):
    db = _db(args)
    where, params = _finding_where(args)
    try:
        res = finding_stats(db, [d for d in args.by.split(",") if d], where, params, top=args.top)
    except QueryError as e:
        raise SystemExit(f"fleetvuln: {e}")
    if args.json:
        return _out(args, res)
    print(f"{res['total']} finding(s) matched; by {', '.join(res['by'])}")
    for g in res["groups"]:
        print(f"{g['count']:>8}  " + "  ".join(f"{d}={g[d]}" for d in res["by"]))
    if res["truncated"]:
        print(f"... more groups (use --top)")


def cmd_mcp(args):
    from .mcp import MCPServer, Pseudonyms, read_token
    db = _db(args)
    if args.resolve:
        real = Pseudonyms(db).resolve(args.resolve.strip())
        if real is None:
            raise SystemExit(f"fleetvuln: unknown pseudonym {args.resolve!r}")
        print(real)
        return
    srv = MCPServer(db, _home(args), read_token(args.token_file), allow_write=args.allow_write,
                    pseudonymize=not args.real_names)
    # stdout carries the protocol only: anything else printed in this process goes to stderr
    proto, sys.stdout = sys.stdout, sys.stderr
    try:
        srv.serve(sys.stdin, proto)
    finally:
        sys.stdout = proto


def cmd_token(args):
    from . import auth
    db = _db(args)
    actor = _human()
    if args.token_cmd == "create":
        tok = auth.create_token(db, args.name, args.scopes.split(","), args.kind, actor, host=args.host)
        tid = db.one("SELECT id FROM tokens WHERE hash=?", (auth._hash(tok),))["id"]
        _out(args, {"token": tok, "id": tid, "name": args.name, "scopes": args.scopes, "kind": args.kind, "host": args.host,
                    "note": "shown once" + ("" if args.host or args.scopes != "inventory" else
                                            "; unbound inventory token: binds to the first NEW host it reports")})
    elif args.token_cmd == "list":
        _out(args, [dict(r) for r in db.q("SELECT id, name, scopes, actor_kind, bound_host, created_at, last_used, revoked_at FROM tokens")])
    elif args.token_cmd == "revoke":
        rows = db.q("SELECT id, revoked_at FROM tokens WHERE id=?", (args.id,)) or \
            db.q("SELECT id, revoked_at FROM tokens WHERE name=? ORDER BY revoked_at IS NOT NULL", (args.id,))
        if not rows:
            raise SystemExit(f"fleetvuln: no token with id or name {args.id!r} (see: fleetvuln token list)")
        active = [r for r in rows if r["revoked_at"] is None]
        if len(active) > 1:
            raise SystemExit(f"fleetvuln: {len(active)} active tokens are named {args.id!r}; revoke by id")
        r = rows[0]
        _out(args, {"id": r["id"], "revoked": auth.revoke_token(db, r["id"], actor),
                    "already_revoked": r["revoked_at"] is not None})


def cmd_config(args):
    from . import config
    db = _db(args)
    if args.config_cmd == "apply":
        _out(args, config.apply(db, config.read_file(args.file), _human(), source=args.file))
    elif args.config_cmd == "export":
        from .db import redact
        doc = config.export(db)
        _out(args, doc if args.secrets else redact(doc))
    elif args.config_cmd == "check":
        from .policy import validate_policy
        doc = config.read_file(args.file)
        errs = config.validate_doc(doc) + (validate_policy(doc.get("policy", {})) if "policy" in doc else [])
        _out(args, {"valid": not errs, "problems": errs})
        sys.exit(0 if not errs else 1)


def cmd_scan(args):
    from . import scan
    db = _db(args)
    with open(args.file, "rb") as f:
        data = f.read(scan.MAX_BYTES + 1)
    try:
        res = scan.import_scan(db, data, _human(), host=args.host, vantage=args.vantage)
    except scan.ScanError as e:
        raise SystemExit(f"fleetvuln: {e}")
    if args.correlate and res["hosts"]:
        from .correlate.runner import correlate
        res["correlation"] = correlate(db, host_ids=res["hosts"], log=lambda m: None)
    _out(args, res)


def cmd_export(args):
    from .portability import export_all
    db = _db(args)
    data = json.dumps(export_all(db, include_audit=args.audit), indent=2, default=str)
    if args.output:
        tmp = args.output + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # an export holds the fleet map
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
        os.replace(tmp, args.output)  # atomic: never a half-written export
    else:
        print(data)


def cmd_import(args):
    from .portability import import_all
    db = _db(args)
    _out(args, import_all(db, json.load(open(args.file, encoding="utf-8")), _human()))


def main(argv=None):
    p = argparse.ArgumentParser(prog="fleetvuln", description="CVE monitoring and triage for heterogeneous Linux fleets")
    p.add_argument("--home", help="data directory (env FLEETVULN_HOME, default ./fleetvuln-data)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("-q", "--quiet", action="store_true")
    p.add_argument("--version", action="version", version=f"fleetvuln {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="create the data directory, apply a config, print initial tokens")
    s.add_argument("--config", help="fleet config file (TOML/JSON)")
    s.set_defaults(fn=cmd_init)

    s = sub.add_parser("serve", help="run the API (and optional UI)")
    s.add_argument("--listen")
    s.add_argument("--no-ui", action="store_true")
    s.set_defaults(fn=cmd_serve)

    s = sub.add_parser("cycle", help="one headless cycle: [collect] -> feeds -> correlate -> briefing -> notify")
    s.add_argument("--collect", action="store_true", help="pull inventory from hosts with ssh/local/docker reachability")
    s.add_argument("--no-feeds", action="store_true")
    s.add_argument("--briefing", action="store_true", help="include the briefing in the output")
    s.set_defaults(fn=cmd_cycle)

    s = sub.add_parser("feeds", help="advisory feeds")
    fs = s.add_subparsers(dest="feeds_cmd", required=True)
    x = fs.add_parser("sync")
    x.add_argument("names", nargs="*")
    x.add_argument("--full", action="store_true")
    fs.add_parser("status")
    x = fs.add_parser("import", help="offline import (air-gapped): osv <zip|dir|file>, nvd <dir|file>, kev <file>, "
                       "redhat-vex <tar|dir|-> (bootstrap; '-' reads the decompressed tar from stdin)")
    x.add_argument("source", choices=["osv", "nvd", "kev", "redhat-vex"])
    x.add_argument("path")
    s.set_defaults(fn=cmd_feeds)

    s = sub.add_parser("collect", help="collect inventory")
    s.add_argument("hosts", nargs="*", help="configured host ids (default: all with a pull method)")
    s.add_argument("--ssh", help="collect from user@host over ssh")
    s.add_argument("--local", action="store_true", help="collect from this machine")
    s.add_argument("--file", help="ingest collector output or JSON manifest from a file ('-' = stdin)")
    s.add_argument("--host-id", help="explicit host identity")
    s.add_argument("--print-script", action="store_true", help="print the collector script")
    s.set_defaults(fn=cmd_collect)

    s = sub.add_parser("correlate", help="full re-correlation (normally done by 'cycle')")
    s.add_argument("hosts", nargs="*")
    s.set_defaults(fn=cmd_correlate)

    s = sub.add_parser("briefing", help="show the briefing")
    s.add_argument("--since", type=int)
    s.add_argument("--limit", type=int, default=40, help="remediation units listed (0: all)")
    s.add_argument("--compact", action="store_true", help="with --json: counts and one line per decision unit")
    s.set_defaults(fn=cmd_briefing)

    s = sub.add_parser("explain", help="why is/isn't HOST affected by VULN")
    s.add_argument("host")
    s.add_argument("vuln")
    s.set_defaults(fn=cmd_explain)

    s = sub.add_parser("findings", help="list findings (filters: comma list = any of)")
    _finding_filter_args(s)
    s.add_argument("--fields", help="comma list of columns to output, e.g. id,host_id,vuln_id,class,weak_evidence")
    s.add_argument("--limit", type=int, default=200)
    s.set_defaults(fn=cmd_findings)

    s = sub.add_parser("stats", help="grouped finding counts, e.g. stats --by class,verdict --open")
    s.add_argument("--by", required=True, help="comma list of up to 4 of: " + ", ".join(DIMENSIONS))
    s.add_argument("--top", type=int, default=50, help="max groups (default 50)")
    _finding_filter_args(s)
    s.set_defaults(fn=cmd_stats)

    s = sub.add_parser("mcp", help="MCP server on stdio: fleetvuln as tools for an AI agent")
    s.add_argument("--token-file", help="file holding the token (default: env FLEETVULN_TOKEN)")
    s.add_argument("--allow-write", action="store_true",
                   help="also offer triage/transition/mitigation/escalation/cycle/feed-sync tools (agent scope)")
    s.add_argument("--real-names", action="store_true",
                   help="do not replace host names/addresses with pseudonyms (only for a model that runs locally)")
    s.add_argument("--resolve", metavar="PSEUDONYM", help="print the host/address behind a pseudonym and exit")
    s.set_defaults(fn=cmd_mcp)

    s = sub.add_parser("token", help="API tokens")
    ts = s.add_subparsers(dest="token_cmd", required=True)
    x = ts.add_parser("create")
    x.add_argument("name")
    x.add_argument("--scopes", default="read", help="comma list of read,inventory,agent,admin")
    x.add_argument("--kind", default="ai", choices=["human", "ai", "system"])
    x.add_argument("--host", default=None, help="inventory tokens: the only host this token may submit for")
    ts.add_parser("list")
    x = ts.add_parser("revoke")
    x.add_argument("id", help="token id or name")
    s.set_defaults(fn=cmd_token)

    s = sub.add_parser("config", help="configuration as data")
    cs = s.add_subparsers(dest="config_cmd", required=True)
    x = cs.add_parser("apply")
    x.add_argument("file")
    x = cs.add_parser("export")
    x.add_argument("--secrets", action="store_true", help="do not redact secret values")
    x = cs.add_parser("check")
    x.add_argument("file")
    s.set_defaults(fn=cmd_config)

    s = sub.add_parser("scan", help="import an external scan (nmap -oX) as evidence of what the internet reaches")
    ss = s.add_subparsers(dest="scmd", required=True)
    x = ss.add_parser("import")
    x.add_argument("file", help="nmap XML output (nmap -oX FILE ...), run from the internet")
    x.add_argument("--host", help="put the whole scan on this host (the public address NAT forwards to it)")
    x.add_argument("--vantage", default="internet", help="where the scan ran from (only 'internet' is used for now)")
    x.add_argument("--correlate", action="store_true", help="re-evaluate the hosts now")
    x.set_defaults(fn=cmd_scan)

    s = sub.add_parser("export", help="export everything that is yours as JSON")
    s.add_argument("-o", "--output")
    s.add_argument("--audit", action="store_true")
    s.set_defaults(fn=cmd_export)

    s = sub.add_parser("import", help="import an export document")
    s.add_argument("file")
    s.set_defaults(fn=cmd_import)

    _global_flags_everywhere(sub)
    args = p.parse_args(argv)
    args.fn(args)


def _global_flags_everywhere(sub) -> None:
    """Accept --json / -q after the subcommand too (`fleetvuln findings --json`), as agents and people expect.
    SUPPRESS keeps a value given before the subcommand from being reset by the subparser's default."""
    for sp in set(sub.choices.values()):
        sp.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="machine-readable output")
        sp.add_argument("-q", "--quiet", action="store_true", default=argparse.SUPPRESS)
        for a in sp._actions:
            if isinstance(a, argparse._SubParsersAction):
                _global_flags_everywhere(a)


if __name__ == "__main__":
    main()
