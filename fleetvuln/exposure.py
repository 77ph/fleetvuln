"""What a host exposes, from the collector's listener records (collectors since 0.1.6).

A listener bound to a loopback address is local; one bound to a specific address takes that address's scope;
one bound to every address (0.0.0.0, ::) takes the widest scope among the host's addresses. A host whose
addresses are all private may still be reachable through NAT or port forwarding, which a host cannot see: such a
listener is 'private', and the exposure label of the host stays the operator's statement.
"""
from __future__ import annotations

import ipaddress
from typing import Optional

from .db import loads

ANY = {"0.0.0.0", "::", "*", ""}
# documentation ranges (RFC 5737, RFC 3849) count as public: no real host has them, and tests use them
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def _ip(a: str):
    a = (a or "").strip()
    if a.startswith("v6:") and len(a) == 35:  # /proc/net/tcp6 hex, as the collector's last fallback reports it
        h = a[3:]
        try:  # four little-endian 32-bit words
            return ipaddress.IPv6Address(bytes.fromhex("".join(h[i:i + 8][j:j + 2] for i in range(0, 32, 8)
                                                               for j in (6, 4, 2, 0))))
        except ValueError:
            return None
    try:
        return ipaddress.ip_address(a.split("%", 1)[0])
    except ValueError:
        return None


def scope(address: str) -> str:
    """'loopback', 'private' or 'public' for one address ('any' for a wildcard bind)."""
    if address in ANY:
        return "any"
    ip = _ip(address)
    if ip is None:
        return "private"  # unparsable: do not claim exposure
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return "loopback"
    # public = routable on the internet (the standard library's is_global: not RFC 1918, CGNAT, link-local,
    # unique-local, multicast, ...)
    return "public" if ip.is_global or any(ip in n for n in DOC_NETS if n.version == ip.version) else "private"


def host_exposure(facts) -> dict:
    """{'derived': internet|internal|local-only|unknown, 'public': [...], 'listeners': [...], 'note': str}."""
    f = loads(facts, {}) if isinstance(facts, (str, bytes)) or facts is None else facts
    exp = (f or {}).get("exposure")
    if not isinstance(exp, dict):
        return {"derived": "unknown", "public": [], "listeners": [], "note": "listeners not collected"}
    addrs = [a for a in exp.get("addresses") or [] if scope(a) not in ("loopback", "any")]
    widest = "public" if any(scope(a) == "public" for a in addrs) else "private" if addrs else "private"
    out = []
    for x in exp.get("listeners") or []:
        s = scope(x.get("address", ""))
        reach = widest if s == "any" else s
        out.append(dict(x, reach=reach))
    public = [x for x in out if x["reach"] == "public"]
    private = [x for x in out if x["reach"] == "private"]
    derived = "internet" if public else "internal" if private else "local-only"
    note = ""
    if derived == "internal" and not any(scope(a) == "public" for a in addrs):
        note = "private addresses only: NAT or port forwarding to this host is not visible from the host"
    if public:
        note = "listening on a public address (a firewall in front is not visible from the host)"
    return {"derived": derived, "public": public, "listeners": out, "note": note, "at": exp.get("at")}


def effective_exposure(host) -> tuple:
    """(exposure, source): the operator's label wins; otherwise what the listeners show."""
    labels = loads(host["labels"], {}) or {}
    if labels.get("exposure"):
        return str(labels["exposure"]), "label"
    d = host_exposure(host["facts"])["derived"]
    return d, "listeners" if d != "unknown" else "none"


def listeners_of(host_exp: dict, names: set, package: Optional[str] = None) -> list:
    """Listeners whose executable, process or owning package matches a component."""
    out = []
    for x in host_exp.get("listeners") or []:
        exe = (x.get("exe") or "").replace(" (deleted)", "")
        base = exe.rsplit("/", 1)[-1].lower()
        pkg = (x.get("package") or "").lower()
        if (package and pkg and (pkg == package.lower() or pkg.startswith(package.lower() + "-"))) or \
                base in names or (x.get("process") or "").lower() in names:
            out.append(x)
    return out


def describe(x: dict) -> str:
    addr = x.get("address") or "*"
    addr = f"[{addr}]" if ":" in addr else addr
    who = (x.get("exe") or x.get("process") or "?")
    return f"{who} {x.get('proto')} {addr}:{x.get('port')} ({x.get('reach', '?')})"
