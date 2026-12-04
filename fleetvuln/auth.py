"""Least-privilege bearer tokens (R-API-6, R-NFR-5).

Scopes:
  read       -- query everything, no writes
  inventory  -- submit inventory only (for push-mode collectors on hosts)
  agent      -- read + inventory + triage, state, mitigations, escalations, cycles
  admin      -- everything, incl. policy/config, tokens and forced transitions

Tokens are random 256-bit values shown once; only their SHA-256 is stored.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Optional

from .db import Actor, Database, now

SCOPES = ("read", "inventory", "agent", "admin")
IMPLIES = {"admin": {"read", "inventory", "agent", "admin"}, "agent": {"read", "inventory", "agent"},
           "read": {"read"}, "inventory": {"inventory"}}


def _hash(tok: str) -> str:
    return hashlib.sha256(tok.encode()).hexdigest()


def create_token(db: Database, name: str, scopes: list[str], actor_kind: str, by: Actor,
                 host: Optional[str] = None) -> str:
    for s in scopes:
        if s not in SCOPES:
            raise ValueError(f"unknown scope '{s}' (valid: {', '.join(SCOPES)})")
    if actor_kind not in ("human", "ai", "system"):
        raise ValueError("actor kind must be human, ai or system")
    tok = "fv_" + secrets.token_urlsafe(32)
    tid = secrets.token_hex(6)
    with db.tx() as c:
        c.execute("INSERT INTO tokens(id, name, hash, scopes, actor_kind, created_at, bound_host) VALUES (?,?,?,?,?,?,?)",
                  (tid, name, _hash(tok), ",".join(sorted(scopes)), actor_kind, now(), host or None))
        db.audit(by, "token.create", "token", tid, None, {"name": name, "scopes": scopes, "kind": actor_kind,
                                                          "host": host})
    return tok


def revoke_token(db: Database, tid: str, by: Actor) -> bool:
    with db.tx() as c:
        cur = c.execute("UPDATE tokens SET revoked_at=? WHERE id=? AND revoked_at IS NULL", (now(), tid))
        if cur.rowcount:
            db.audit(by, "token.revoke", "token", tid)
        return bool(cur.rowcount)


def authenticate(db: Database, tok: Optional[str]) -> Optional[Actor]:
    if not tok:
        return None
    r = db.one("SELECT * FROM tokens WHERE hash=? AND revoked_at IS NULL", (_hash(tok),))
    if r is None:
        return None
    granted: set = set()
    for s in r["scopes"].split(","):
        granted |= IMPLIES.get(s, set())
    ts = now()
    if not r["last_used"] or r["last_used"][:15] != ts[:15]:  # at most one write per token per ~10 minutes
        try:
            with db.tx() as c:
                c.execute("UPDATE tokens SET last_used=? WHERE id=?", (ts, r["id"]))
        except Exception:  # bookkeeping only: never fail a request (e.g. read-only API) because of it
            pass
    return Actor(r["name"], r["actor_kind"], granted, r["id"], r["bound_host"])


def bind_token(db: Database, tid: str, host_id: str) -> None:
    with db.tx() as c:
        c.execute("UPDATE tokens SET bound_host=? WHERE id=? AND bound_host IS NULL", (host_id, tid))
        db.audit(Actor("fleetvuln", "system", {"admin"}), "token.bind", "token", tid, None, {"host": host_id},
                 reason="first inventory submitted with this inventory token")


def server_secret(db: Database) -> bytes:
    """Per-installation HMAC key (UI sessions/CSRF).  Kept in ``meta``, never in
    config or the audit trail."""
    r = db.one("SELECT value FROM meta WHERE key='server_secret'")
    if r is None:
        with db.tx() as c:
            c.execute("INSERT OR IGNORE INTO meta(key, value) VALUES('server_secret', ?)", (secrets.token_hex(32),))
        r = db.one("SELECT value FROM meta WHERE key='server_secret'")
    return bytes.fromhex(r["value"])


def sign(db: Database, value: str) -> str:
    return hmac.new(server_secret(db), value.encode(), hashlib.sha256).hexdigest()
