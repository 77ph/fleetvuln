"""SQLite storage.  One file, WAL mode, no server; fits old hardware and
air-gapped segments (R-NFR-1, R-NFR-3).

Change tracking: every row that the agent may want as a delta carries a
``seq`` taken from one global, monotonically increasing counter, so
"what changed since cursor N" is a single indexed query (R-FEED-4, R-API-2).

The ``audit`` table is append-only: triggers refuse UPDATE and DELETE
(R-NFR-6).
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

SCHEMA_VERSION = 1

SCHEMA = r"""
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS counter (name TEXT PRIMARY KEY, value INTEGER NOT NULL);

-- ------------------------------------------------------------------ inventory
CREATE TABLE IF NOT EXISTS hosts (
  id TEXT PRIMARY KEY,                 -- stable host identity (operator id or machine-id)
  name TEXT,
  kind TEXT NOT NULL DEFAULT 'host',   -- host | image | appliance
  machine_id TEXT,
  os_id TEXT, os_version TEXT, os_codename TEXT, os_pretty TEXT, os_family TEXT,
  eol INTEGER,                         -- 1 end-of-life, 0 supported, NULL unknown
  distro_ecosystems TEXT,              -- JSON list of advisory ecosystems for this OS
  arch TEXT,
  kernel_release TEXT, kernel_version TEXT,
  reachability TEXT,                   -- JSON {method, target, ...}
  labels TEXT NOT NULL DEFAULT '{}',   -- JSON {key: value}
  groups_ TEXT NOT NULL DEFAULT '[]',  -- JSON list
  facts TEXT NOT NULL DEFAULT '{}',    -- JSON free-form (ubuntu_pro, collector warnings, ...)
  last_inventory_at TEXT,
  inventory_source TEXT,
  last_collect_error TEXT,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  seq INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS host_aliases (
  host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  alias TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'name',
  PRIMARY KEY (host_id, alias)
);
CREATE INDEX IF NOT EXISTS ix_alias ON host_aliases(alias);

CREATE TABLE IF NOT EXISTS components (
  id INTEGER PRIMARY KEY,
  host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  key TEXT NOT NULL,                   -- stable identity within the host: class:name[:path]
  class TEXT NOT NULL,                 -- package | source-build | kernel | ecosystem | image | firmware
  name TEXT NOT NULL,                  -- package / component name
  version TEXT,
  pkg_type TEXT,                       -- deb | rpm | apk (packages)
  source_name TEXT, source_version TEXT,
  ecosystem TEXT,                      -- PyPI, npm, ... (ecosystem deps)
  upstream TEXT,                       -- normalized upstream project identity
  cpe TEXT,                            -- vendor:product
  path TEXT,
  detection TEXT,                      -- how it was found
  arch TEXT,
  extra TEXT NOT NULL DEFAULT '{}',
  UNIQUE (host_id, key)
);
CREATE INDEX IF NOT EXISTS ix_comp_src ON components(source_name);
CREATE INDEX IF NOT EXISTS ix_comp_name ON components(name);
CREATE INDEX IF NOT EXISTS ix_comp_cpe ON components(cpe);

-- ------------------------------------------------------------------ vulnerability data
CREATE TABLE IF NOT EXISTS vulns (
  id TEXT PRIMARY KEY,                 -- CVE id, or source id when no CVE exists
  summary TEXT,
  published TEXT, modified TEXT,
  cvss_score REAL, cvss_vector TEXT, cvss_version TEXT,
  severity TEXT,                       -- critical|high|medium|low|none|unknown
  kev INTEGER NOT NULL DEFAULT 0, kev_added TEXT, kev_ransomware TEXT,
  epss REAL,
  refs TEXT NOT NULL DEFAULT '[]',
  sources TEXT NOT NULL DEFAULT '{}',  -- JSON {source: {advisory ids, modified}}
  distro_priority TEXT NOT NULL DEFAULT '{}',
  first_seen TEXT NOT NULL,
  seq INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_vuln_seq ON vulns(seq);
-- exploit availability per CVE (feeds/exploits.py): public attack code, scanners, claimed proofs of concept
CREATE TABLE IF NOT EXISTS signals (
  vuln_id TEXT NOT NULL, source TEXT NOT NULL, kind TEXT NOT NULL, ref TEXT NOT NULL,
  title TEXT, published TEXT, first_seen TEXT NOT NULL,
  PRIMARY KEY (vuln_id, source, ref)
);
CREATE INDEX IF NOT EXISTS ix_signals_source ON signals(source);
CREATE INDEX IF NOT EXISTS ix_vuln_pub ON vulns(published);
CREATE TABLE IF NOT EXISTS revoked_sessions (nonce TEXT PRIMARY KEY, expires INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS advisories (
  id TEXT PRIMARY KEY,                 -- source-scoped: osv:DSA-5000-1, nvd:CVE-..., local:...
  source TEXT NOT NULL,
  modified TEXT,
  withdrawn TEXT,
  digest TEXT
);
CREATE TABLE IF NOT EXISTS advisory_vulns (
  advisory_id TEXT NOT NULL, vuln_id TEXT NOT NULL,
  PRIMARY KEY (advisory_id, vuln_id)
);
CREATE INDEX IF NOT EXISTS ix_av_vuln ON advisory_vulns(vuln_id);

-- one row per (advisory, ecosystem, package) statement
CREATE TABLE IF NOT EXISTS affected (
  id INTEGER PRIMARY KEY,
  advisory_id TEXT NOT NULL,
  kind TEXT NOT NULL,                  -- distro | upstream | cna | ecosystem
  ecosystem TEXT NOT NULL,             -- 'Debian:12', 'cpe', 'cna', 'PyPI', ...
  package TEXT NOT NULL,               -- source/binary package, cpe vendor:product, product name
  scheme TEXT NOT NULL,                -- dpkg | rpm | apk | generic | ...
  ranges TEXT NOT NULL DEFAULT '[]',   -- JSON list of {introduced, fixed, last_affected, ...}
  versions TEXT NOT NULL DEFAULT '[]', -- JSON explicit affected versions
  status TEXT,                         -- affected | unfixed | not-affected | ...
  meta TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS ix_aff_pkg ON affected(ecosystem, package);
CREATE INDEX IF NOT EXISTS ix_aff_adv ON affected(advisory_id);
CREATE INDEX IF NOT EXISTS ix_aff_kpkg ON affected(kind, package);

-- compact record that a distro tracks a package for some release (rows for releases absent from the fleet
-- are not stored in 'affected'); answers "does the tracker list this package for other releases?"
CREATE TABLE IF NOT EXISTS distro_presence (
  advisory_id TEXT NOT NULL, ecosystem TEXT NOT NULL, package TEXT NOT NULL,
  PRIMARY KEY (advisory_id, ecosystem, package)
);
CREATE INDEX IF NOT EXISTS ix_presence_pkg ON distro_presence(package);

-- a distribution security team's per-release triage (Debian tracker: no-dsa, ignored, undetermined, ...);
-- ecosystem is a release ('Debian:12') or the whole family ('Debian') for a statement that applies to all releases
CREATE TABLE IF NOT EXISTS distro_notes (
  ecosystem TEXT NOT NULL, package TEXT NOT NULL, vuln_id TEXT NOT NULL,
  source TEXT NOT NULL, status TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', urgency TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (ecosystem, package, vuln_id)
);
CREATE INDEX IF NOT EXISTS ix_distro_notes_vuln ON distro_notes(vuln_id);

CREATE TABLE IF NOT EXISTS ecosystem_stats (
  ecosystem TEXT PRIMARY KEY, source TEXT, records INTEGER NOT NULL DEFAULT 0, last_modified TEXT
);

CREATE TABLE IF NOT EXISTS feed_state (
  source TEXT PRIMARY KEY,
  cursor TEXT, last_run TEXT, last_success TEXT, status TEXT, error TEXT,
  stats TEXT NOT NULL DEFAULT '{}'
);

-- ------------------------------------------------------------------ findings and lifecycle
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY,
  host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  component_key TEXT NOT NULL,
  vuln_id TEXT NOT NULL,
  verdict TEXT NOT NULL,               -- affected | possibly-affected | not-affected | unknown
  strategy TEXT NOT NULL,
  explanation TEXT NOT NULL,           -- JSON, deterministic
  fix_version TEXT,
  remediation TEXT,                    -- JSON {action, via, note}
  state TEXT NOT NULL DEFAULT 'new',
  applicability TEXT,                  -- applicable | not-applicable | NULL (untriaged)
  state_reason TEXT,
  review_at TEXT,
  severity TEXT, effective_severity TEXT,
  priority TEXT,                       -- P1..P4 / below-threshold (policy)
  mitigations TEXT NOT NULL DEFAULT '[]',
  rationale TEXT,                      -- latest structured triage rationale (JSON)
  miss INTEGER NOT NULL DEFAULT 0,
  reopen_count INTEGER NOT NULL DEFAULT 0,
  first_seen TEXT NOT NULL, updated_at TEXT NOT NULL,
  verdict_changed_at TEXT,
  seq INTEGER NOT NULL DEFAULT 0,
  created_seq INTEGER NOT NULL DEFAULT 0,
  UNIQUE (host_id, component_key, vuln_id)
);
CREATE INDEX IF NOT EXISTS ix_find_seq ON findings(seq);
CREATE INDEX IF NOT EXISTS ix_find_state ON findings(state);
CREATE INDEX IF NOT EXISTS ix_find_vuln ON findings(vuln_id);

CREATE TABLE IF NOT EXISTS mitigations (
  id INTEGER PRIMARY KEY,
  title TEXT NOT NULL,
  kind TEXT NOT NULL,                  -- feature-disabled | firewalled | input-blocked | config | other
  rationale TEXT NOT NULL,
  scope TEXT NOT NULL,                 -- JSON {vulns:[..]|'*', hosts:[..], labels:{..}, components:[..]}
  effect TEXT NOT NULL,                -- not-exploitable | reduced
  severity_cap TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  review_at TEXT,
  created_by TEXT NOT NULL, created_at TEXT NOT NULL,
  retired_at TEXT, retired_reason TEXT,
  seq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS escalations (
  id INTEGER PRIMARY KEY,
  finding_id INTEGER,
  subject TEXT NOT NULL,
  reason TEXT NOT NULL,
  rule TEXT,
  raised_by TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'open',  -- open | cleared
  created_at TEXT NOT NULL, cleared_at TEXT, cleared_by TEXT, clear_reason TEXT,
  dedupe_key TEXT UNIQUE,
  seq INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS notifications (
  dedupe_key TEXT NOT NULL, channel TEXT NOT NULL, sent_at TEXT NOT NULL, status TEXT,
  PRIMARY KEY (dedupe_key, channel)
);

-- ------------------------------------------------------------------ config, auth, audit
CREATE TABLE IF NOT EXISTS config (
  key TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, updated_at TEXT, updated_by TEXT
);
CREATE TABLE IF NOT EXISTS tokens (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, scopes TEXT NOT NULL,
  actor_kind TEXT NOT NULL DEFAULT 'ai', created_at TEXT NOT NULL, last_used TEXT, revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS idempotency (
  key TEXT NOT NULL, token_id TEXT NOT NULL, request_hash TEXT NOT NULL, status INTEGER NOT NULL,
  response TEXT NOT NULL, created_at TEXT NOT NULL,
  PRIMARY KEY (key, token_id)
);
CREATE TABLE IF NOT EXISTS cycles (
  id INTEGER PRIMARY KEY, started_at TEXT NOT NULL, finished_at TEXT, status TEXT NOT NULL,
  from_seq INTEGER, to_seq INTEGER, stats TEXT NOT NULL DEFAULT '{}', errors TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL, actor_kind TEXT NOT NULL,   -- human | ai | system
  action TEXT NOT NULL,
  object_type TEXT NOT NULL, object_id TEXT NOT NULL,
  before TEXT, after TEXT,
  reason TEXT,
  details TEXT,
  cseq INTEGER NOT NULL DEFAULT 0      -- value of the change counter when written (delta queries)
);
CREATE INDEX IF NOT EXISTS ix_audit_cseq ON audit(cseq);
CREATE INDEX IF NOT EXISTS ix_audit_obj ON audit(object_type, object_id);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
  BEGIN SELECT RAISE(ABORT, 'audit trail is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
  BEGIN SELECT RAISE(ABORT, 'audit trail is append-only'); END;
"""


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(s: Optional[str]) -> Optional[datetime]:
    if not s:
        return None
    s = s.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        # OSV uses nanoseconds; trim to micro
        import re
        m = re.match(r"(.*\.\d{6})\d*(.*)", s)
        if not m:
            return None
        dt = datetime.fromisoformat(m.group(1) + m.group(2))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def dumps(v: Any) -> str:
    return json.dumps(v, sort_keys=True, separators=(",", ":"), default=str)


def loads(s: Optional[str], default: Any = None) -> Any:
    if s is None or s == "":
        return default
    return json.loads(s)


class Database:
    """Thin wrapper around a SQLite file.  One connection per thread."""

    def __init__(self, path: str):
        self.path = path
        self._local = threading.local()
        d = os.path.dirname(os.path.abspath(path))
        os.makedirs(d, exist_ok=True)
        self.conn.executescript(SCHEMA)  # executescript manages its own transaction
        if "corr_seq" not in {r[1] for r in self.conn.execute("PRAGMA table_info(cycles)")}:
            # migration: the seq snapshot taken before correlation (changes after it go to the next cycle)
            self.conn.execute("ALTER TABLE cycles ADD COLUMN corr_seq INTEGER")
            self.conn.commit()
        ncols = {r[1] for r in self.conn.execute("PRAGMA table_info(notifications)")}
        if "attempts" not in ncols:  # migration: failed deliveries back off instead of retrying every cycle
            self.conn.execute("ALTER TABLE notifications ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0")
            self.conn.execute("ALTER TABLE notifications ADD COLUMN next_attempt_at TEXT")
            self.conn.commit()
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(tokens)")}
        if "bound_host" not in cols:  # migration: inventory tokens bound to one host
            self.conn.execute("ALTER TABLE tokens ADD COLUMN bound_host TEXT")
            self.conn.commit()
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(escalations)")}
        if "scope" not in cols:  # migration: policy escalations per remediation unit, reopened on new findings
            self.conn.execute("ALTER TABLE escalations ADD COLUMN scope TEXT")
            self.conn.execute("ALTER TABLE escalations ADD COLUMN reopens INTEGER NOT NULL DEFAULT 0")
            self.conn.commit()
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(vulns)")}
        if "exploit" not in cols:  # migration: strongest public exploit signal (feeds/exploits.py)
            self.conn.execute("ALTER TABLE vulns ADD COLUMN exploit TEXT")
            self.conn.execute("ALTER TABLE vulns ADD COLUMN exploit_first_seen TEXT")
            self.conn.commit()
        with self.tx() as c:
            c.execute("INSERT OR IGNORE INTO meta(key, value) VALUES('schema_version', ?)", (str(SCHEMA_VERSION),))
            c.execute("INSERT OR IGNORE INTO counter(name, value) VALUES('seq', 0)")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    @property
    def conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=60, isolation_level=None, check_same_thread=False)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA synchronous=NORMAL")
            self._local.conn = c
            self._local.depth = 0
        return c

    @contextmanager
    def tx(self):
        """Nestable write transaction (BEGIN IMMEDIATE at the outermost level)."""
        c = self.conn
        depth = getattr(self._local, "depth", 0)
        if depth == 0:
            # the connection's busy timeout (60 s) already waits for the write lock; one bounded wait in total,
            # not 50 retries of it (which could block a request for most of an hour)
            c.execute("BEGIN IMMEDIATE")
        self._local.depth = depth + 1
        try:
            yield c
        except BaseException:
            self._local.depth = depth
            if depth == 0:
                c.execute("ROLLBACK")
            raise
        else:
            self._local.depth = depth
            if depth == 0:
                c.execute("COMMIT")

    def q(self, sql: str, params: Iterable = ()) -> list[sqlite3.Row]:
        return self.conn.execute(sql, tuple(params)).fetchall()

    def one(self, sql: str, params: Iterable = ()) -> Optional[sqlite3.Row]:
        return self.conn.execute(sql, tuple(params)).fetchone()

    def next_seq(self) -> int:
        with self.tx() as c:
            c.execute("UPDATE counter SET value = value + 1 WHERE name='seq'")
            return c.execute("SELECT value FROM counter WHERE name='seq'").fetchone()[0]

    def current_seq(self) -> int:
        return self.one("SELECT value FROM counter WHERE name='seq'")[0]

    # ---------------------------------------------------------------- audit
    def audit(self, actor: "Actor", action: str, object_type: str, object_id: Any,
              before: Any = None, after: Any = None, reason: Optional[str] = None,
              details: Any = None) -> None:
        with self.tx() as c:
            c.execute(
                "INSERT INTO audit(ts, actor, actor_kind, action, object_type, object_id, before, after, reason, details,"
                " cseq) VALUES (?,?,?,?,?,?,?,?,?,?,(SELECT value FROM counter WHERE name='seq'))",
                (now(), actor.name, actor.kind, action, object_type, str(object_id),
                 None if before is None else dumps(before), None if after is None else dumps(after),
                 reason, None if details is None else dumps(details)),
            )

    # ---------------------------------------------------------------- config
    def get_config(self, key: str, default: Any = None) -> Any:
        r = self.one("SELECT value FROM config WHERE key=?", (key,))
        return loads(r["value"]) if r else default

    def set_config(self, key: str, value: Any, actor: "Actor", reason: str = "") -> int:
        with self.tx() as c:
            old = c.execute("SELECT value, version FROM config WHERE key=?", (key,)).fetchone()
            ver = (old["version"] + 1) if old else 1
            c.execute("INSERT INTO config(key, value, version, updated_at, updated_by) VALUES(?,?,?,?,?)"
                      " ON CONFLICT(key) DO UPDATE SET value=excluded.value, version=excluded.version,"
                      " updated_at=excluded.updated_at, updated_by=excluded.updated_by",
                      (key, dumps(value), ver, now(), actor.name))
            self.audit(actor, "config.set", "config", key, redact(loads(old["value"])) if old else None,
                       redact(value), reason)
            return ver


_SECRET_KEYS = ("password", "secret", "token", "api_key", "apikey", "authorization",
                "url", "webhook", "username", "identity")  # webhook URLs usually embed their secret


def redact(v: Any) -> Any:
    """Mask secret-looking values before they reach the audit trail or an export."""
    if isinstance(v, dict):
        return {k: ("***" if any(s in k.lower() for s in _SECRET_KEYS) and isinstance(x, str)
                    and not x.startswith(("env:", "file:")) else redact(x)) for k, x in v.items()}
    if isinstance(v, list):
        return [redact(x) for x in v]
    return v


def resolve_secret(v: Optional[str]) -> Optional[str]:
    """Config values may reference secrets indirectly: ``env:VAR`` or ``file:/path``."""
    if not isinstance(v, str):
        return v
    if v.startswith("env:"):
        return os.environ.get(v[4:], "")
    if v.startswith("file:"):
        with open(v[5:], encoding="utf-8") as f:
            return f.read().strip()
    return v


class Actor:
    """Who did something: a human, the AI agent, or the system itself."""

    __slots__ = ("name", "kind", "scopes", "token_id", "bound_host")

    def __init__(self, name: str, kind: str = "system", scopes: Iterable[str] = (), token_id: str = "",
                 bound_host: Optional[str] = None):
        assert kind in ("human", "ai", "system"), kind
        self.name = name
        self.kind = kind
        self.scopes = frozenset(scopes)
        self.token_id = token_id
        self.bound_host = bound_host  # inventory-only tokens: the one host they may write

    def __repr__(self) -> str:
        return f"Actor({self.name!r}, {self.kind!r})"


SYSTEM = Actor("fleetvuln", "system", {"admin"})
