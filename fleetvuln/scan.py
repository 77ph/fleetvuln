"""An external scan as evidence of reach: what an attacker on the internet sees of a host, as an operator's scanner
saw it.

The operator scans from outside, with nmap (-oX), and imports the XML. Only typed fields are read: address, protocol,
port number, port state, and the scan's time and port ranges. Service banners, scripts and anything else in the file
are ignored. fleetvuln itself never scans.

For each listener the collector reported, against the addresses the scan covered:
- 'open': the scan reached it, so it is reachable from the internet, whatever the host's own view. This covers a port
  forwarded through NAT to a private address, and a firewall this server misread;
- 'closed': every scanned address that covers its port found it closed or filtered. A listener that looked public is
  then 'filtered', like one the host firewall drops;
- no state: the port was not in the scan's range, the state was ambiguous (open|filtered), or the scan is older than
  MAX_AGE_DAYS. The listener keeps the reach it had.

A loopback listener is never judged: a scan of the same port number is someone else's socket."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from typing import Optional

from .db import Database, dumps, loads, now

MAX_BYTES = 64 << 20
MAX_ADDRESSES = 65536
MAX_PORTS = 65536 * 2
MAX_AGE_DAYS = 30
OPEN, CLOSED = "open", "closed"
_STATE = {"open": OPEN, "closed": CLOSED, "filtered": CLOSED, "closed|filtered": CLOSED}   # others: ambiguous
_ADDR = re.compile(r"^[0-9A-Fa-f.:]{2,45}$")


class ScanError(ValueError):
    pass


def _ranges(spec: str) -> list:
    out = []
    for part in (spec or "").split(","):
        a, _, b = part.partition("-")
        if a.isdigit() and (not b or b.isdigit()):
            lo, hi = int(a), int(b or a)
            if 0 < lo <= hi <= 65535:
                out.append([lo, hi])
    return out[:4096]


def parse_nmap(data: bytes) -> dict:
    """{'at': ISO time, 'addresses': {addr: {'ports': {'tcp/443': open|closed}, 'default': {proto: state},
    'scanned': {proto: [[lo, hi], ...]}}}} from nmap's XML output."""
    if len(data) > MAX_BYTES:
        raise ScanError(f"the scan is larger than {MAX_BYTES >> 20} MB")
    head = data[:4096].lower()
    # nmap writes '<!DOCTYPE nmaprun>' and never defines entities: refuse any definition (entity expansion, XXE)
    if b"<!entity" in data.lower() or (b"<!doctype" in head and b"[" in head.split(b"<!doctype", 1)[1].split(b">")[0]):
        raise ScanError("the XML defines entities or an internal DTD: not nmap output")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as e:
        raise ScanError(f"not well-formed XML: {e}") from None
    if root.tag != "nmaprun":
        raise ScanError("not nmap XML output (the root element is not nmaprun)")
    try:
        at = datetime.fromtimestamp(int(root.get("start") or 0), timezone.utc)
    except (ValueError, OverflowError, OSError):
        at = None
    if not at or at.year < 2000:
        raise ScanError("the scan has no start time")
    scanned = {}
    for si in root.findall("scaninfo"):
        proto = (si.get("protocol") or "").lower()
        if proto in ("tcp", "udp"):
            scanned.setdefault(proto, []).extend(_ranges(si.get("services") or ""))
    out, nports = {}, 0
    for h in root.findall("host"):
        st = h.find("status")
        if st is not None and st.get("state") == "down":
            continue
        addrs = [a.get("addr") for a in h.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")]
        addrs = [a for a in addrs if a and _ADDR.match(a)]
        if not addrs:
            continue
        ports, default = {}, {}
        pe = h.find("ports")
        for ex in (pe.findall("extraports") if pe is not None else []):
            s = _STATE.get(ex.get("state") or "")
            # one kind of unlisted port only: with several (some filtered, some closed) both mean closed
            if s:
                for proto in scanned:
                    default[proto] = s if default.get(proto) in (None, s) else None
        for p in (pe.findall("port") if pe is not None else []):
            proto, num = (p.get("protocol") or "").lower(), p.get("portid") or ""
            s = p.find("state")
            if proto not in ("tcp", "udp") or not num.isdigit() or s is None or nports >= MAX_PORTS:
                continue
            ports[f"{proto}/{int(num)}"] = _STATE.get(s.get("state") or "", "")
            nports += 1
        for a in addrs:
            if len(out) < MAX_ADDRESSES:
                out[a] = {"ports": ports, "default": {k: v for k, v in default.items() if v}, "scanned": scanned}
    return {"at": at.strftime("%Y-%m-%dT%H:%M:%SZ"), "addresses": out}


def port_state(entry: dict, proto: str, port: int) -> str:
    """open, closed or '' for one address of a scan."""
    key = f"{proto}/{port}"
    if key in entry.get("ports", {}):
        return entry["ports"][key]
    if any(lo <= port <= hi for lo, hi in (entry.get("scanned") or {}).get(proto, [])):
        return (entry.get("default") or {}).get(proto, "")
    return ""


def _fresh(scan: dict, at: Optional[datetime] = None) -> bool:
    try:
        t = datetime.strptime(scan.get("at", ""), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return False
    return (at or datetime.now(timezone.utc)) - t <= timedelta(days=MAX_AGE_DAYS)


def listener_state(scan: Optional[dict], x: dict, loopback: bool) -> str:
    """open, closed or '' for one listener, by a host's stored scan."""
    if not isinstance(scan, dict) or loopback or not _fresh(scan):
        return ""
    proto = (x.get("proto") or "").lower()
    try:
        port = int(x.get("port") or 0)
    except (TypeError, ValueError):
        return ""
    addrs = scan.get("addresses") or {}
    own = (x.get("address") or "").strip("[]")
    entries = [addrs[own]] if own in addrs else list(addrs.values())
    states = {port_state(e, proto, port) for e in entries} - {""}
    if OPEN in states:
        return OPEN
    return CLOSED if states == {CLOSED} else ""


def import_scan(db: Database, data: bytes, actor, host: Optional[str] = None, vantage: str = "internet") -> dict:
    """Store a scan on the hosts it covers: by the addresses hosts reported, or all of it on one named host (a scan
    of the public address a NAT forwards to it). Each host is re-evaluated in the next correlation."""
    if vantage != "internet":
        raise ScanError("only a scan from the internet is used for now (vantage=internet)")
    scan = parse_nmap(data)
    by_host = {}
    unmatched = []
    if host:
        r = db.one("SELECT id FROM hosts WHERE id=?", (host,)) or \
            db.one("SELECT host_id AS id FROM host_aliases WHERE alias=?", (host,))
        if not r:
            raise ScanError(f"no such host: {host}")
        by_host[r["id"]] = dict(scan["addresses"])
    else:
        for a, entry in scan["addresses"].items():
            r = db.one("SELECT host_id FROM host_aliases WHERE alias=? AND kind='address'", (a,))
            if r:
                by_host.setdefault(r["host_id"], {})[a] = entry
            else:
                unmatched.append(a)
    stored = []
    with db.tx() as c:
        for hid, addrs in by_host.items():
            row = c.execute("SELECT facts FROM hosts WHERE id=?", (hid,)).fetchone()
            f = loads(row["facts"], {}) or {}
            old = f.get("scan") if isinstance(f.get("scan"), dict) else None
            if old and old.get("at", "") > scan["at"]:
                continue   # an older scan never replaces a newer one
            f["scan"] = {"source": "nmap", "vantage": vantage, "at": scan["at"], "imported": now(),
                         "addresses": addrs}
            c.execute("UPDATE hosts SET facts=?, seq=? WHERE id=?", (dumps(f), db.next_seq(), hid))
            stored.append(hid)
        db.audit(actor, "scan.import", "scan", scan["at"], None,
                 {"hosts": stored, "addresses": len(scan["addresses"]), "unmatched": len(unmatched)},
                 reason=f"nmap vantage={vantage}")
    return {"at": scan["at"], "hosts": sorted(stored), "unmatched": sorted(unmatched)[:200],
            "stale": not _fresh(scan),
            "next": "correlation runs in the next cycle (POST /api/v1/cycles) or immediately with ?correlate=true"}
