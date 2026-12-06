"""Configuration as data (R-CFG-2).

One declarative file (TOML or JSON) describes the fleet, feeds, policy,
notifications and extra component identities.  ``fleetvuln config apply``
loads it into the database (idempotent, audited); the API can change the same
objects; ``fleetvuln config export`` writes the database view back out in the
same shape, so the file kept under version control and the live state can be
diffed.  The digest of the last applied file is kept, and the briefing warns
when the live policy has drifted from it.
"""
from __future__ import annotations

import hashlib
import json
import os
from typing import Any, Optional

from . import inventory
from .db import Actor, Database, dumps, loads, now
from .policy import DEFAULT_POLICY, validate_policy

try:  # Python 3.11+
    import tomllib  # type: ignore
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore

CONFIG_SECTIONS = ("server", "feeds", "collect", "notify", "plugins")

DEFAULTS: dict = {
    "server": {"listen": "127.0.0.1:8470", "ui": True, "tls_cert": "", "tls_key": "", "max_body_mb": 64},
    "feeds": {"osv": {"enabled": True, "ecosystems": ["auto"]}, "debian-tracker": {"enabled": True},
              "ubuntu-vex": {"enabled": True},
              "redhat-vex": {"enabled": True},
              "nvd": {"enabled": True},
              "kev": {"enabled": True}, "epss": {"enabled": False}, "local": {"enabled": True, "paths": []},
              "offline": False},
    "collect": {"ssh_options": ["-o", "BatchMode=yes", "-o", "ConnectTimeout=20", "-o", "ServerAliveInterval=15"],
                "timeout": 600, "parallel": 4},
    "notify": {},
    "plugins": {},
}


class ConfigError(ValueError):
    pass


DECLARED = "declared in fleet config"  # default detection of [[components]] entries

def read_file(path: str) -> dict:
    with open(path, "rb") as f:
        raw = f.read()
    if path.endswith(".json"):
        return json.loads(raw)
    if tomllib is None:
        raise ConfigError("TOML needs Python 3.11+; use a .json config file instead")
    return tomllib.loads(raw.decode("utf-8"))


def digest(doc: dict) -> str:
    return hashlib.sha256(dumps(doc).encode()).hexdigest()[:16]


def get(db: Database, section: str) -> dict:
    from .policy import deep_merge
    return deep_merge(DEFAULTS.get(section, {}), db.get_config(section, {}) or {})


def install_aliases(db: Database) -> None:
    """Extra upstream identities from config extend the shipped table."""
    for name, entry in (db.get_config("aliases", {}) or {}).items():
        e = {"probe": "", "regex": "", "cpe": [], "names": [], "cna": []}
        e.update(entry)
        inventory.KNOWN[name] = e


TOP_LEVEL = CONFIG_SECTIONS + ("aliases", "policy", "hosts", "components")
# sections whose keys are fixed; feeds, notify (channel names) and plugins are keyed by name
SECTION_KEYS = {"server": tuple(DEFAULTS["server"]), "collect": tuple(DEFAULTS["collect"])}


def validate_doc(doc) -> list[str]:
    """Structural problems of a config document: a misplaced or misspelt key is reported, not silently ignored.

    Keys starting with '_' are comments and always allowed."""
    if not isinstance(doc, dict):
        return ["the config document must be an object"]
    errs = []

    def where_else(k: str) -> str:
        return f"; '{k}' is a top-level section" if k in TOP_LEVEL else ""
    for k in doc:
        if not k.startswith("_") and k not in TOP_LEVEL:
            errs.append(f"unknown top-level key '{k}' (known: {', '.join(TOP_LEVEL)})")
    for sec in CONFIG_SECTIONS:
        if sec in doc and not isinstance(doc[sec], dict):
            errs.append(f"{sec} must be an object")
    for sec, keys in SECTION_KEYS.items():
        for k in (doc.get(sec) or {}) if isinstance(doc.get(sec), dict) else ():
            if not k.startswith("_") and k not in keys:
                errs.append(f"{sec}: unknown key '{k}' (known: {', '.join(keys)}){where_else(k)}")
    notify = doc.get("notify")
    if isinstance(notify, dict):
        for name, ch in notify.items():
            if name.startswith("_"):
                continue
            if not isinstance(ch, dict) or not ch.get("type"):
                errs.append(f"notify.{name}: a channel needs a 'type' (webhook, email, command or a plugin's)")
    return errs


def apply(db: Database, doc: dict, actor: Actor, source: str = "file") -> dict:
    """Apply a declarative config document.  Returns a summary of changes."""
    errs = validate_doc(doc)
    if errs:
        raise ConfigError("invalid config: " + "; ".join(errs))
    summary: dict = {"hosts": 0, "components": 0, "sections": [], "policy": False}
    pol = doc.get("policy")
    if pol is not None:
        errs = validate_policy(pol)
        if errs:
            raise ConfigError("invalid policy: " + "; ".join(errs))
    for sec in CONFIG_SECTIONS:
        if sec in doc:
            if db.get_config(sec) != doc[sec]:
                db.set_config(sec, doc[sec], actor, reason=f"config apply ({source})")
                summary["sections"].append(sec)
    if "aliases" in doc:
        if db.get_config("aliases") != doc["aliases"]:
            db.set_config("aliases", doc["aliases"], actor, reason=f"config apply ({source})")
            summary["sections"].append("aliases")
        install_aliases(db)
    if pol is not None and (db.get_config("policy") or {}) != pol:  # export writes {} for a never-set policy
        db.set_config("policy", pol, actor, reason=f"config apply ({source})")
        summary["policy"] = True
    for h in doc.get("hosts", []) or []:
        upsert_host_meta(db, h, actor)
        summary["hosts"] += 1
    by_host: dict[str, list] = {}
    for c in doc.get("components", []) or []:
        c = dict(c)
        hid = c.pop("host")
        c.setdefault("class", "source-build")
        c.setdefault("detection", DECLARED)
        by_host.setdefault(hid, []).append(c)
    for hid, comps in by_host.items():
        inventory.ingest(db, {"host": {"id": hid}, "components": comps}, actor, host_id=hid, origin="config",
                         mode="replace")
        summary["components"] += len(comps)
    db.set_config("applied", {"digest": digest(doc), "at": now(), "source": source}, actor, reason="config apply")
    if pol is not None:
        db.set_config("applied_policy_digest", digest(pol), actor, reason="config apply")
    return summary


def _same(stored, wanted: str) -> bool:
    """Equal by meaning: JSON columns compare as values, and NULL equals an empty object/list."""
    if stored == wanted:
        return True
    try:
        a = loads(stored, None) if stored is not None else None
        b = loads(wanted, None)
    except (TypeError, ValueError):
        return False
    return (a or None) == (b or None) if isinstance(b, (dict, list)) or b is None else False


def upsert_host_meta(db: Database, h: dict, actor: Actor) -> None:
    hid = h.get("id")
    if not hid:
        raise ConfigError("every [[hosts]] entry needs an id")
    ts = now()
    with db.tx() as c:
        old = c.execute("SELECT * FROM hosts WHERE id=?", (hid,)).fetchone()
        labels = h.get("labels", {})
        groups = h.get("groups", [])
        reach = h.get("reachability", {}) or {}
        from .collect import ReachabilityError, validate_reachability
        try:
            validate_reachability(reach, hid)
        except ReachabilityError as e:
            raise ConfigError(f"host {hid}: {e}")
        facts = loads(old["facts"], {}) if old else {}
        if "eol" in h:
            facts["eol_override"] = bool(h["eol"])
        else:
            facts.pop("eol_override", None)
        if "ubuntu_pro" in h:
            facts["ubuntu_pro"] = bool(h["ubuntu_pro"])
        if "owner" in h:
            facts["owner"] = h["owner"]
        new = {"name": h.get("name", hid), "kind": h.get("kind", "host"), "labels": dumps(labels),
               "groups_": dumps(groups), "reachability": dumps(reach), "facts": dumps(facts)}
        if old and all(_same(old[k], v) for k, v in new.items()) and (
                "eol" not in h or old["eol"] == int(bool(h["eol"]))):
            return  # compared by meaning: a host created by its own report has NULL reachability, config says {}
        seq = db.next_seq()
        if old:
            c.execute("UPDATE hosts SET name=?, kind=?, labels=?, groups_=?, reachability=?, facts=?, updated_at=?, seq=?"
                      + (", eol=?" if "eol" in h else "") + " WHERE id=?",
                      (*new.values(), ts, seq, *([int(bool(h["eol"]))] if "eol" in h else []), hid))
        else:
            c.execute("INSERT INTO hosts(id, name, kind, labels, groups_, reachability, facts, eol, created_at, updated_at, seq)"
                      " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                      (hid, *new.values(), int(bool(h["eol"])) if "eol" in h else None, ts, ts, seq))
        for a in h.get("aliases", []) or []:
            c.execute("INSERT OR IGNORE INTO host_aliases(host_id, alias, kind) VALUES(?,?,'name')", (hid, a))
        db.audit(actor, "host.configure", "host", hid,
                 {k: old[k] for k in new} if old else None, new, reason="fleet config")


def export(db: Database) -> dict:
    out: dict[str, Any] = {}
    for sec in CONFIG_SECTIONS + ("aliases",):
        v = db.get_config(sec)
        if v is not None:
            out[sec] = v
    out["policy"] = db.get_config("policy", {}) or {}
    hosts = []
    for h in db.q("SELECT * FROM hosts ORDER BY id"):
        e: dict[str, Any] = {"id": h["id"]}
        if h["name"] and h["name"] != h["id"]:
            e["name"] = h["name"]
        if h["kind"] != "host":
            e["kind"] = h["kind"]
        for k, col in (("labels", "labels"), ("groups", "groups_"), ("reachability", "reachability")):
            v = loads(h[col], None)
            if v:
                e[k] = v
        facts = loads(h["facts"], {})
        if facts.get("eol_override") is not None:
            e["eol"] = facts["eol_override"]
        hosts.append(e)
    out["hosts"] = hosts
    comps = []
    for c in db.q("SELECT * FROM components ORDER BY host_id, id"):
        if loads(c["extra"], {}).get("origin") == "config":
            e = {"host": c["host_id"], "class": c["class"], "name": c["name"], "version": c["version"]}
            # every declared field, so that apply(export()) is a no-op: a field lost here comes back as a default,
            # which counts as an inventory change and costs the host a full re-correlation
            for k in ("path", "cpe", "ecosystem", "pkg_type", "source_name", "source_version", "arch",
                      "detection"):
                if c[k] and not (k == "detection" and c[k] == DECLARED):
                    e[k] = c[k]
            comps.append(e)
    if comps:
        out["components"] = comps
    return out


def policy_drift(db: Database) -> Optional[str]:
    applied = db.get_config("applied_policy_digest")
    if applied is None:
        return None
    cur = digest(db.get_config("policy", {}) or {})
    if cur != applied:
        return "live policy differs from the last applied config file (changed via API/UI); export and commit it, or re-apply the file"
    return None
