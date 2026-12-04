"""Optional notifications for escalation/awareness only (R-SCHED-3).

Channels are configured under ``[notify.<name>]`` with ``type`` = webhook |
email | command (or a plugin), and ``events`` = ["escalation", "cycle"].
Each (event, channel) pair is sent at most once (R-SCHED-4).
"""
from __future__ import annotations

import json
import smtplib
import subprocess
import urllib.request
from email.message import EmailMessage

from .db import Database, dumps, now, resolve_secret


def webhook(ch: dict, event: dict) -> None:
    body = json.dumps(event).encode()
    headers = {"Content-Type": "application/json", "User-Agent": "fleetvuln"}
    if ch.get("authorization"):
        headers["Authorization"] = resolve_secret(ch["authorization"]) or ""
    req = urllib.request.Request(resolve_secret(ch["url"]) or "", data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=int(ch.get("timeout", 20))) as r:
        r.read()


def email(ch: dict, event: dict) -> None:
    msg = EmailMessage()
    subject = f"[fleetvuln] {event.get('title', event.get('type'))}"
    msg["Subject"] = " ".join(subject.split())[:200]  # no CR/LF or other control whitespace in a header
    msg["From"] = ch["from"]
    msg["To"] = ", ".join(ch["to"] if isinstance(ch["to"], list) else [ch["to"]])
    msg.set_content(event.get("text") or json.dumps(event, indent=2))
    host, port = ch.get("smtp_host", "localhost"), int(ch.get("smtp_port", 25))
    with smtplib.SMTP(host, port, timeout=30) as s:
        if ch.get("starttls"):
            s.starttls()
        if ch.get("username"):
            s.login(ch["username"], resolve_secret(ch.get("password")) or "")
        s.send_message(msg)


def command(ch: dict, event: dict) -> None:
    """Run a program with the event JSON on stdin (ticketing, chat CLIs, ...)."""
    subprocess.run(ch["argv"], input=json.dumps(event).encode(), timeout=int(ch.get("timeout", 60)), check=True)


def dispatch(db: Database, cfg: dict, events: list[dict], log=print) -> dict:
    from . import plugins
    channels = cfg.get("notify") or {}
    if not channels or not events:
        return {"sent": 0}
    impls = plugins.notifiers(cfg)
    sent = failed = 0
    for name, ch in channels.items():
        if not ch.get("enabled", True):
            continue
        fn = impls.get(ch.get("type", ""))
        if fn is None:
            log(f"notify: channel {name}: unknown type {ch.get('type')}")
            continue
        wanted = set(ch.get("events", ["escalation"]))
        for ev in events:
            if ev["type"] not in wanted:
                continue
            key = ev["dedupe_key"]
            if db.one("SELECT 1 FROM notifications WHERE dedupe_key=? AND channel=? AND status='sent'", (key, name)):
                continue
            try:
                fn(ch, ev)
                status = "sent"
                sent += 1
            except Exception as e:
                status = "failed"
                failed += 1
                # never log the exception text: it may quote a resolved secret (webhook URL, file contents)
                detail = f"HTTP {e.code}" if hasattr(e, "code") else type(e).__name__
                log(f"notify: {name}: delivery failed ({detail})")
            with db.tx() as c:
                c.execute("INSERT INTO notifications(dedupe_key, channel, sent_at, status) VALUES(?,?,?,?)"
                          " ON CONFLICT(dedupe_key, channel) DO UPDATE SET sent_at=excluded.sent_at, status=excluded.status",
                          (key, name, now(), status))
    return {"sent": sent, "failed": failed}
