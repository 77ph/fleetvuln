"""What a host exposes, from the collector's listener records (collectors since 0.1.6).

A listener bound to a loopback address is local; one bound to a specific address takes that address's scope;
one bound to every address (0.0.0.0, ::) takes the widest scope among the host's addresses. A host whose
addresses are all private may still be reachable through NAT or port forwarding, which a host cannot see: such a
listener is 'private', and the exposure label of the host stays the operator's statement.
"""
from __future__ import annotations

import ipaddress
import re
from fnmatch import fnmatchcase
from functools import lru_cache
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


@lru_cache(maxsize=256)
def _host_exposure_text(facts: str) -> dict:
    return _host_exposure(loads(facts, {}))


def host_exposure(facts) -> dict:
    """{'derived': internet|internal|local-only|unknown, 'public': [...], 'listeners': [...], 'note': str}.
    The result is shared between callers (cached per facts text): do not modify it."""
    if isinstance(facts, str):
        return _host_exposure_text(facts)
    return _host_exposure(loads(facts, {}) if isinstance(facts, bytes) or facts is None else facts)


def _host_exposure(f) -> dict:
    exp = (f or {}).get("exposure")
    if not isinstance(exp, dict):
        return {"derived": "unknown", "public": [], "listeners": [], "note": "listeners not collected"}
    addrs = [a for a in exp.get("addresses") or [] if scope(a) not in ("loopback", "any")]
    widest = "public" if any(scope(a) == "public" for a in addrs) else "private" if addrs else "private"
    out = []
    from .scan import listener_state
    scan = (f or {}).get("scan")
    for x in exp.get("listeners") or []:
        s = scope(x.get("address", ""))
        reach = widest if s == "any" else s
        if x.get("firewall") == "filtered" and reach in ("public", "private"):
            reach = "filtered"   # the host firewall drops new connections to it (firewall.py)
        seen = listener_state(scan, x, s == "loopback")   # an external scan: what the attacker sees wins (scan.py)
        if seen == "open":
            reach = "public"
        elif seen == "closed" and reach == "public":
            reach = "filtered"
        y = dict(x, reach=reach)
        if seen:
            y["scan"] = f"{seen} {str(scan.get('at', ''))[:10]}"
        out.append(y)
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
    f = loads(host["facts"], {}) or {}
    if f.get("container.parent_exposure"):
        # a container is exposed as far as the host it runs on: its own route is judged per finding (reach_state)
        return str(f["container.parent_exposure"]), (
            "label" if f.get("container.parent_exposure_src") == "label" else "listeners")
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
    seen = (x.get("scan") or "").split()
    how = (f", seen open by an external scan on {seen[1]}" if seen and seen[0] == "open" and len(seen) > 1 else "")
    return f"{who} {x.get('proto')} {addr}:{x.get('port')} ({x.get('reach', '?')}{how})"


def closed_by(x: dict) -> str:
    """Why a listener whose reach is 'filtered' is not reached."""
    seen = (x.get("scan") or "").split()
    if seen and seen[0] == "closed":
        return f"an external scan from the internet on {seen[1] if len(seen) > 1 else '?'} found it closed or filtered"
    return "the host firewall drops new connections to it"


def _vector(v: Optional[str]) -> dict:
    out = {}
    for part in (v or "").split("/"):
        k, _, val = part.partition(":")
        if k and val and k != "CVSS":
            out[k] = val
    return out


def _matches(names: set, wanted: list) -> bool:
    for w in wanted:
        w = w.lower()
        if (w.endswith("*") and any(n.startswith(w[:-1]) for n in names)) or w in names:
            return True
    return False


def component_names(comp) -> set:
    from .inventory import upstream_identity
    out = set()
    for n in (comp["name"], comp["source_name"], comp["upstream"]):
        if n:
            out.add(n.lower())
            out.add(upstream_identity(n)["upstream"].lower())
    return out


# Reachability from the internet, as the attacker sees it (docs/reachability.md):
#   reachable    a path from the internet is shown by collected facts
#   unverified   it would be reachable, but a fact needed to show or refute it is missing: counted as reachable
#   conditional  a path exists only under a stated condition (a foothold on the host, an adjacent network, the
#                application routing attacker input to it)
#   unreachable  the collected facts show no path from the internet (it may still be reached after a foothold)
#   not-exposed  the host does not face the internet
STATES = ("reachable", "unverified", "conditional", "unreachable", "not-exposed")
COUNTS_AS_REACHABLE = ("reachable", "unverified")


def reachable(host, comp, vuln) -> tuple:
    """(reachable from the internet?, why): reach_state() collapsed to the policy's boolean (unverified counts)."""
    state, why = reach_state(host, comp, vuln)
    return state in COUNTS_AS_REACHABLE, why


def cut(f: dict, *scopes: str) -> Optional[str]:
    """The first of these collector lists cut at its limit (fact collector.truncated.SCOPE) or not read at all
    (collector.failed.SCOPE), as words for a reason."""
    for sc in scopes:
        why = f.get(f"collector.failed.{sc}")
        if why:
            return f"the collector could not read {sc}: {why}"
        v = f.get(f"collector.truncated.{sc}")
        if v:
            lim = str(v).split("/")[0]
            return f"the collector kept only the first {lim} entries of {sc}"
    return None


def reach_state(host, comp, vuln) -> tuple:
    """(state, why) for one finding: see STATES. A missing fact never makes anything unreachable."""
    data = _data()
    exp, src = effective_exposure(host)
    if exp != "internet" or comp is None:
        return "not-exposed", ""
    av = _vector(vuln["cvss_vector"] if vuln is not None else None).get("AV")
    if av == "A":
        return "conditional", "needs an adjacent network (CVSS AV:A)"
    if av and av != "N":
        return "conditional", f"needs a foothold on the host first (CVSS AV:{av})"
    names = component_names(comp)
    f = loads(host["facts"], {}) or {}
    binary = _binary_of(comp)
    if binary is not None and binary.get("build"):
        return "unreachable", (f"a build dependency of {binary.get('binary', '?')} (a build script or procedural "
                               "macro): it ran when the program was built and is not compiled into it")
    if f.get("container.route") and comp["class"] == "ecosystem":
        # the application a container runs, and its dependencies: in the request path whenever input gets in
        if f["container.route"] in ("isolated", "no-network"):
            return "unreachable", f.get("container.route_why") or ""
        return "unverified", ("a dependency of the application the container runs: "
                              + (f.get("container.route_why") or f["container.route"]))
    if f.get("container.route") and f["container.route"] != "published":
        return _container_reach(comp, names, f["container.route"], f.get("container.route_why") or "", data)
    if comp["class"] == "kernel":
        if av == "N":
            summary = (vuln["summary"] if vuln is not None and "summary" in vuln.keys() else None) or ""
            mods = kernel_modules_named(summary)
            if mods:
                f = loads(host["facts"], {}) or {}
                states = {m: f.get(f"kmod.{m}") for m in mods}
                if "unknown" in states.values():   # no module tree for the running kernel (collector.failed.kmod)
                    states = {}
                if states and all(states.values()) and not any(st in ("loaded", "builtin") for st in states.values()):
                    desc = ", ".join(f"{m} {st}" for m, st in states.items())
                    if all(st in ("blocked", "absent") for st in states.values()):
                        return "unreachable", f"a kernel flaw in a module this host cannot load ({desc})"
                    return "conditional", (f"a kernel flaw in a module that is not loaded ({desc}): a packet from "
                                           "the internet cannot load it, only a process on the host can")
            sub, kind = kernel_subsystem(summary)
            if kind == "local":
                return "conditional", (f"a kernel flaw in {sub}, which takes no input from the network: reaching it "
                                       "needs a foothold on the host, whatever the CVSS vector says")
            if kind == "adjacent":
                return "conditional", (f"a kernel flaw in {sub}: reaching it needs radio or link-layer proximity "
                                       "(an adjacent network), not the internet")
            return "reachable", "a network-exploitable kernel flaw on an internet-facing host" + (
                f" ({sub})" if sub else "")
        return "conditional", "a kernel flaw with no attack vector published yet (most need a local foothold)"
    if comp["class"] == "exposure":
        return _exposure_reach(host, comp, src)
    from .apps import profile_of
    prof = profile_of(comp)
    if prof is not None:
        return _app_reach(host, comp, prof, src, data)
    if binary is not None:
        return _binary_reach(host, binary.get("binary") or "", src)
    lock = _lockfile_of(comp)
    if lock is not None:
        # a dependency installed under a site root: served the way the application there is served
        eco = comp["ecosystem"] if "ecosystem" in comp.keys() else ""
        if lock.get("scope") == "dev":
            return "conditional", (f"a dependency in a developer or build tree ({lock.get('root', '?')}): its code runs "
                                   "when the project is built, installed or tested there, not on a request")
        return _app_reach(host, comp, {"app": "lockfile", "runtime": "php" if eco == "Packagist" else "unknown",
                                       "root": lock.get("root") or "",
                                       "what": f"a dependency ({lock.get('lockfile', '').rsplit('/', 1)[-1]}) of the "
                                               f"application at {lock.get('root', '?')}"}, src, data)
    install = _global_install_of(comp)
    if install is not None:
        return _global_reach(host, comp, install, src)
    if any(fnmatchcase((comp["name"] or "").lower(), w) for w in data.get("not_services") or []):
        return "unreachable", "a client or tool package: it does not listen"
    summary = (vuln["summary"] if vuln is not None and "summary" in vuln.keys() else None) or ""
    cs = client_side(names, summary)
    if cs:
        return "unreachable", (f"the flaw is in {cs}: it is attacked when the host connects out to a malicious "
                               "server, not through the listening service, which does not run that code")
    e = host_exposure(host["facts"])
    services, served = data["network_services"], data.get("served_through_listeners") or []
    parsers = data.get("input_parsers") or []
    if e["derived"] == "unknown":
        if _matches(names, services) or _matches(names, served):
            return "unverified", "a network service on an internet-facing host (listeners not collected)"
        if _matches(names, parsers):
            return "conditional", ("parses files an application may hand it (uploads, imports): reachable only if "
                                   "the application routes attacker input to it (listeners not collected)")
        return "conditional", "not a network service (listeners not collected: judged by name)"
    # a label saying internet covers NAT and port forwarding the host cannot see: private listeners count too
    cands = [x for x in e["listeners"] if x["reach"] == "public" or (src == "label" and x["reach"] == "private")]
    short = cut(f, "listeners")   # a listener past the limit may be this component's: absence proves nothing
    if not cands:
        if short:
            return "unverified", f"no public listener among those collected ({short})"
        dropped = [x for x in e["listeners"] if x["reach"] == "filtered"]
        return "unreachable", "nothing listens on a public address" + (
            f" ({len(dropped)} listening port(s) are not reached, e.g. {describe(dropped[0])}: "
            f"{closed_by(dropped[0])})" if dropped else "")
    own = listeners_of({"listeners": cands}, names, comp["name"])
    path = (comp["path"] or "") if "path" in comp.keys() else ""
    own += [x for x in cands if path and (x.get("exe") or "").replace(" (deleted)", "") == path and x not in own]
    if own:
        more = f" and {len(own) - 1} more" if len(own) > 1 else ""
        return "reachable", f"listens: {describe(own[0])}{more}"
    anon = [x for x in cands if not (x.get("exe") or x.get("process") or x.get("package"))]
    web_ports = set(data.get("web_ports") or [])
    web_names = set(data.get("web_servers") or [])
    web = [x for x in cands if (x.get("proto") == "tcp" or x.get("port") == 443) and (
        _listener_names(x) & web_names or (x in anon and x.get("port") in web_ports))]
    if _matches(names, served):
        if not web:
            return "unreachable", "no public web listener to serve it through"
        php = _php_wiring(host, comp, names, web)
        if php is not None and php[0]:
            gate = _gated(host, None, web)   # PHP runs only for requests nginx let through
            if gate:
                return "conditional", (f"{php[1]}; but every site nginx serves asks for {gate} first: reachable "
                                       "without authentication only through a flaw in that check")
        if php is not None and not php[0] and cut(f, "nginx.fastcgi", "apache.fastcgi", "php.fpm_pools",
                                                  "php.fpm_masters", "apache.php_modules"):
            php = None   # the route to this branch may be among the entries the collector did not keep
        if php is not None:
            return ("reachable" if php[0] else "unreachable"), php[1]
        if php_branch(comp) is not None:
            return "unverified", (f"served through the host's public web listener ({describe(web[0])}); which PHP "
                                  "branch it hands requests to is not known")
        return "reachable", f"served through the host's public web listener ({describe(web[0])})"
    if _matches(names, services) and anon:
        ports = _service_ports(names, data.get("service_ports") or {})
        hit = [x for x in anon if ports is None or x.get("port") in ports]
        if hit and f.get("container.route") == "published":
            return "unverified", (f"a network service in a container that publishes its port ({describe(hit[0])}); "
                                  "which process in the container answers is not visible from the host")
        if hit:
            return "unverified", (f"a network service, and a public listener on its port is not attributed "
                                  f"(collector without root): {describe(hit[0])}" if ports else
                                  "a network service, and a public listener's process is not visible (collector "
                                  "without root)")
    if web and _matches(names, parsers):
        return "conditional", ("parses files a web application may hand it (uploads, imports, fetched URLs): "
                               "reachable only if the application routes attacker input to it")
    dropped = _firewalled(e, names, comp["name"], path)
    if dropped:
        return "unreachable", f"listens on {describe(dropped[0])}, but {closed_by(dropped[0])}"
    if short and (_matches(names, services) or _matches(names, served)):
        return "unverified", f"a network service not seen listening publicly ({short})"
    return "unreachable", "does not listen on a public address"


def _firewalled(e: dict, names: set, package: Optional[str], path: str) -> list:
    """A component's own listeners that the host firewall or an external scan closes."""
    filt = {"listeners": [x for x in e["listeners"] if x["reach"] == "filtered"]}
    own = listeners_of(filt, names, package)
    return own + [x for x in filt["listeners"] if path and (x.get("exe") or "").replace(" (deleted)", "") == path
                  and x not in own]


def _webroot_reach(host, comp, src: str) -> tuple:
    """A file nobody meant to publish, in a directory nginx serves: reached when a public web listener serves it."""
    data = _data()
    path = comp["path"] or ""
    e = host_exposure(host["facts"])
    if e["derived"] == "unknown":
        return "unverified", f"{path}, on an internet-facing host (listeners not collected)"
    cands = [x for x in e["listeners"] if x["reach"] == "public" or (src == "label" and x["reach"] == "private")]
    anon = [x for x in cands if not (x.get("exe") or x.get("process") or x.get("package"))]
    web = [x for x in cands if (x.get("proto") == "tcp" or x.get("port") == 443) and (
        _listener_names(x) & set(data.get("web_servers") or []) or (x in anon and x.get("port") in
                                                                       set(data.get("web_ports") or [])))]
    if not web:
        return "unreachable", f"{path}, but no public web listener serves it"
    off = _not_served(host, path, web)
    if off:
        return "unreachable", f"{path}, but {off}"
    gate, spoof = _file_gate(host, comp, path, web)
    if gate:
        return "conditional", f"{path}, but nginx serves its directory only to a client with {gate}"
    if comp["name"] == "webroot-writable-php":
        return "conditional", (f"{path}: nginx serves it and runs PHP there, and the PHP user can write it; reached "
                               f"only with a way to put a file there (an upload, a flaw that writes) ({describe(web[0])})")
    if comp["name"] in ("webroot-autoindex", "webroot-status"):
        what = "a directory listing" if comp["name"] == "webroot-autoindex" else "the stub_status page"
        site = f"the server block for {path}" if path else "a server block"
        return "reachable", f"anyone can request {what} from {site} ({describe(web[0])}){spoof}"
    return "reachable", (f"anyone can request {path.rsplit('/', 1)[-1]}: nginx serves its directory "
                         f"({describe(web[0])}){spoof}")


def _file_gate(host, comp, path: str, web: list) -> tuple:
    """(what nginx asks before it hands out the file, or None; the note for a spoofable allow list). A newer
    collector names the gate of the location that serves the file (why words gate-open, gate-basic, ...); else it
    is judged from the directories nginx serves (nginx.gates)."""
    keys = comp.keys()
    extra = comp["extra"] if "extra" in keys else None
    extra = extra if isinstance(extra, dict) else (loads(extra, {}) if extra else {})
    words = (extra or {}).get("why") or []
    kinds = {w[5:] for w in words if w.startswith("gate-")}
    if not kinds:
        return _gated(host, path, web), _spoofed(host, path)
    if any("nginx" not in _listener_names(x) for x in web):
        return None, ""   # another web server listens too: its own rules are not read
    need = kinds & set(_GATE_WORDS)
    spoof = (" (its nginx allow list does not count: nginx takes the client's address from a header any client can "
             "set, set_real_ip_from trusting almost every address)") if "allow-spoofable" in kinds else ""
    return (" or ".join(_GATE_WORDS[k] for k in sorted(need)) if need else None), spoof


_RUNTIMES = {"java", "python", "node", "nodejs", "ruby", "perl", "php"}


def _exposure_reach(host, comp, src: str) -> tuple:
    """A service that may answer without authentication (noauth.py): reached when it listens on a public address."""
    from . import noauth
    s = noauth.services().get(comp["name"]) or {}
    if s.get("where") == "webroot":
        return _webroot_reach(host, comp, src)
    names = {n.lower() for n in s.get("names") or []} | {comp["name"].lower()}
    ports = set(s.get("ports") or [])
    path = comp["path"] or ""
    e = host_exposure(host["facts"])
    if e["derived"] == "unknown":
        return "unverified", f"{comp['name']} on an internet-facing host (listeners not collected)"
    cands = [x for x in e["listeners"] if x["reach"] == "public" or (src == "label" and x["reach"] == "private")]
    if path:
        own = [x for x in cands if (x.get("exe") or "").replace(" (deleted)", "") == path]
    else:
        own = [x for x in cands if _listener_names(x) & (names - _RUNTIMES)]
    if _RUNTIMES & {path.rsplit("/", 1)[-1].lower().rstrip("0123456789.")} and own:
        # a runtime (java, python, node) runs other programs too: only its listeners on the service's ports are it
        mine = [x for x in own if x.get("port") in ports]
        if not mine:
            return "unverified", (f"{comp['name']} runs in {path}, which listens on a public address "
                                  f"({describe(own[0])}); whether that listener is {comp['name']} is not known")
        own = mine
    if own:
        more = f" and {len(own) - 1} more" if len(own) > 1 else ""
        return "reachable", f"{comp['name']} listens on a public address: {describe(own[0])}{more}"
    anon = [x for x in cands if not (x.get("exe") or x.get("process") or x.get("package")) and x.get("port") in ports]
    if anon:
        return "unverified", (f"a public listener on a port {comp['name']} uses is not attributed (collector without "
                              f"root): {describe(anon[0])}")
    inner = [x for x in e["listeners"] if x["reach"] != "public" and x not in cands and (
        ((x.get("exe") or "").replace(" (deleted)", "") == path) if path else bool(_listener_names(x) & (names - _RUNTIMES)))]
    if _RUNTIMES & {path.rsplit("/", 1)[-1].lower().rstrip("0123456789.")}:
        inner = [x for x in inner if x.get("port") in ports]
    hop = _forwarded_to(host, e, inner, src)
    if hop:
        x, server, t, web = hop
        gate = _gated(host, None, web) if server == "nginx" else None
        why = (f"{comp['name']} listens only on {describe(x)}, but {server} on the host forwards requests to it "
               f"({t}), so it answers through the public web server")
        if gate:
            return "conditional", f"{why}; every site nginx serves asks for {gate} first"
        return "reachable", why
    dropped = _firewalled(e, names - _RUNTIMES, None, path)
    if dropped:
        return "unreachable", (f"{comp['name']} listens on {describe(dropped[0])}, but {closed_by(dropped[0])}: open "
                               "to whoever is already on the host")
    return "unreachable", (f"{comp['name']} listens on no public address: open to whoever is already on the host or "
                           "its network, or reaches it through an application there (request forgery)")


def _forwarded_to(host, e: dict, inner: list, src: str) -> Optional[tuple]:
    """(listener, server, target, public web listeners) when a public web server on the host forwards requests to one
    of these non-public listeners (nginx proxy_pass, Apache ProxyPass, HAProxy server lines, as collected)."""
    if not inner:
        return None
    f = loads(host["facts"], {}) or {}
    data = _data()
    web_names = set(data.get("web_servers") or [])
    web = [x for x in e["listeners"] if (x["reach"] == "public" or (src == "label" and x["reach"] == "private"))
           and _listener_names(x) & web_names]
    addrs = {a for a in ((f.get("exposure") or {}).get("addresses") or []) if isinstance(a, str)}
    local = {"127.0.0.1", "localhost", "::1", "0.0.0.0", "::"} | addrs
    for w in web:
        names = _listener_names(w)
        for key, fact in _PROXY_FACTS:
            if key not in names or f.get(fact) is None:
                continue
            for t in str(f.get(fact)).split():
                h, _, port = t.rpartition(":")
                h = h[1:-1] if h.startswith("[") and h.endswith("]") else h
                if not port.isdigit() or h not in local:
                    continue
                for x in inner:
                    a = x.get("address") or ""
                    if x.get("port") == int(port) and (a in ("0.0.0.0", "::", "*", h) or
                                                       (scope(a) == "loopback" and scope(h) in ("loopback", "any"))
                                                       or h == "localhost" and scope(a) == "loopback"):
                        return x, key, t, [v for v in web if key in _listener_names(v)]
    return None


def _binary_of(comp) -> Optional[dict]:
    """extra of a crate cargo auditable recorded in a program: {binary, build}."""
    keys = comp.keys() if hasattr(comp, "keys") else comp
    if comp["class"] != "ecosystem" or "extra" not in keys or not comp["extra"]:
        return None
    extra = comp["extra"] if isinstance(comp["extra"], dict) else loads(comp["extra"], {})
    return extra if isinstance(extra, dict) and extra.get("binary") else None


def _binary_reach(host, path: str, src: str) -> tuple:
    """A crate compiled into a Rust program: reached when that program listens on a public address."""
    what = f"a crate compiled into {path}"
    e = host_exposure(host["facts"])
    if e["derived"] == "unknown":
        return "unverified", f"{what} on an internet-facing host (listeners not collected)"
    cands = [x for x in e["listeners"] if x["reach"] == "public" or (src == "label" and x["reach"] == "private")]
    own = [x for x in cands if path and (x.get("exe") or "").replace(" (deleted)", "") == path]
    if own:
        more = f" and {len(own) - 1} more" if len(own) > 1 else ""
        return "reachable", f"{what}, which listens: {describe(own[0])}{more}"
    return "conditional", (f"{what}: the program does not listen on a public address; its code runs when a user, a "
                           "job or a local service invokes it")


def _lockfile_of(comp) -> Optional[dict]:
    keys = comp.keys() if hasattr(comp, "keys") else comp
    if comp["class"] != "ecosystem" or "extra" not in keys or not comp["extra"]:
        return None
    extra = comp["extra"] if isinstance(comp["extra"], dict) else loads(comp["extra"], {})
    return extra if isinstance(extra, dict) and extra.get("lockfile") else None


def _container_reach(comp, names: set, route: str, why: str, data: dict) -> tuple:
    """A container no port of which is published on a public address: how else the attacker gets in."""
    if any(fnmatchcase((comp["name"] or "").lower(), w) for w in data.get("not_services") or []):
        return "unreachable", "a client or tool package: it does not listen"
    if route in ("isolated", "no-network"):
        return "unreachable", why
    services, served = data["network_services"], data.get("served_through_listeners") or []
    if _matches(names, services) or _matches(names, served):
        return "unverified", why
    if _matches(names, data.get("input_parsers") or []):
        return "conditional", ("parses files an application may hand it (uploads, imports): reachable only if the "
                               f"application routes attacker input to it ({why})")
    return "unreachable", f"does not listen ({why})"


def container_routes(parent_facts: dict, by_label: bool, containers: list) -> dict:
    """{container name: (route, why)}: how input from the internet can reach each running container, judged from
    the host. 'published' (a port on a public address; or any non-loopback one when an operator label says the host
    is reached through NAT), 'proxied' (nginx on the host forwards to it), 'via-container' (a network shared with
    a published container, which may route to it),
    'via-host-proxy' (a public web server on the host may forward to it), 'host-network', 'shared-netns',
    'cluster' (a Kubernetes pod: a Service or Ingress may route to it), 'isolated' or 'no-network'. A route that
    cannot be ruled out stays open."""
    e = _host_exposure(parent_facts)
    addrs = [a for a in ((parent_facts.get("exposure") or {}).get("addresses") or []) if scope(a) not in ("loopback", "any")]
    widest = "public" if any(scope(a) == "public" for a in addrs) else "private"
    data = _data()
    web_names, web_ports = set(data.get("web_servers") or []), set(data.get("web_ports") or [])
    host_web = [x for x in e["listeners"] if (x["reach"] == "public" or (by_label and x["reach"] == "private"))
                and (_listener_names(x) & web_names or (not (x.get("exe") or x.get("process")) and x.get("port") in web_ports))
                and not _listener_names(x) & {"docker-proxy", "rootlessport", "conmon"}]
    # each public web server's forwarding targets, where its configuration is read (nginx, Apache, HAProxy); None:
    # not read (another server, or an older collector), so it may forward anywhere
    def targets_of(x) -> Optional[list]:
        names = _listener_names(x)
        for key, fact in _PROXY_FACTS:
            if key in names:
                v = parent_facts.get(fact)
                return None if v is None else str(v).split()
        return None
    known = [(x, targets_of(x)) for x in host_web]
    targets = sorted({t for _, ts in known for t in ts or []})
    open_web = [x for x, ts in known if ts is None or any(t in ("variable", "unresolved") for t in ts)]
    local_names = {"127.0.0.1", "localhost", "0.0.0.0", "::1", "::"} | set(addrs)
    host_may_forward = bool(open_web)
    forwarder = open_web[:1]

    def proxied_to(c) -> Optional[str]:
        ips = {n.get("ip") for n in c.get("networks") or [] if n.get("ip")}
        hports = {p["port"] for p in c.get("ports") or []}
        for t in targets or []:
            h, _, port = t.rpartition(":")
            h = h[1:-1] if h.startswith("[") and h.endswith("]") else h
            if not port.isdigit():
                continue
            if h in ips or h == c["name"] or (h in local_names and int(port) in hports):
                return t
        return None

    out, pending = {}, []
    for c in containers:
        nm = c.get("network_mode") or ""
        if nm == "none":
            out[c["name"]] = ("no-network", "the container has no network")
            continue
        if nm == "host":
            out[c["name"]] = ("host-network", "the container shares the host's network: what listens there is the host's")
            continue
        pub = []
        for p in c.get("ports") or []:
            s = scope(p["address"])
            reach = widest if s == "any" else s
            if reach == "public" or (by_label and reach == "private"):
                pub.append(p)
        if pub:
            more = f" and {len(pub) - 1} more" if len(pub) > 1 else ""
            out[c["name"]] = ("published", f"the container publishes {pub[0]['address']}:{pub[0]['port']} -> "
                                           f"{pub[0]['container_port']}{more}")
        else:
            pending.append(c)
    for c in pending:
        nm = c.get("network_mode") or ""
        if nm.startswith("container:"):
            ref = nm.split(":", 1)[1]
            r = out.get(ref)
            if r and r[0] in ("isolated", "no-network"):
                out[c["name"]] = r
            else:
                out[c["name"]] = ("shared-netns", f"the container shares the network of another container ({ref[:12]})"
                                                  + (f": {r[1]}" if r else ", which is not resolved here"))
            continue
        t = proxied_to(c)
        if t:
            out[c["name"]] = ("proxied", f"no public port of its own, but nginx on the host forwards to it ({t})")
            continue
        mine = {n["name"] for n in c.get("networks") or []}
        peers = [x for x in containers if x["name"] != c["name"] and out.get(x["name"], ("",))[0] == "published"
                 and mine & {n["name"] for n in x.get("networks") or []}]
        judged = [(x, _proxy_routes(x, c)) for x in peers]
        by_label = next(((x, why) for x, (r, why) in judged if r == "label"), None)
        maybe = next(((x, why) for x, (r, why) in judged if r == "maybe"), None)
        if by_label:
            out[c["name"]] = ("proxied", f"no public port of its own, but {by_label[0]['name']} routes to it "
                                         f"({by_label[1]})")
        elif maybe:
            peer = maybe[0]
            shared = sorted(mine & {n["name"] for n in peer.get("networks") or []})[0]
            out[c["name"]] = ("via-container", f"no public port of its own, but it shares network {shared} with "
                                               f"{peer['name']}, which is published and may route to it"
                              + (f" ({maybe[1]})" if maybe[1] else ""))
        elif nm == "kubernetes":
            # a Service (NodePort, LoadBalancer) or an Ingress may route to any pod; they live in the cluster's
            # API, not on the node, so the route cannot be ruled out here
            out[c["name"]] = ("cluster", "a Kubernetes pod with no public port on this node: a Service or Ingress "
                                         "of the cluster may route to it (not visible from the node)")
        elif host_may_forward:
            out[c["name"]] = ("via-host-proxy", f"no public port of its own, but a public web server on the host "
                                                f"({describe(forwarder[0])}) may forward to it" + (
                                                    " (a forwarding target is set at run time)"
                                                    if targets_of(forwarder[0]) is not None else ""))
        else:
            notes = [f"{_server_name(x)} forwards only to {' '.join(ts[:5])}" for x, ts in known if ts]
            notes += [f"{x['name']}: {why}" for x, (r, why) in judged if r == "no"]
            out[c["name"]] = ("isolated", "nothing publishes the container on a public address or routes to it, and "
                                          "no public web server on the host forwards to it" + (
                                              f" ({'; '.join(notes)})" if notes else ""))
    return out


_PROXY_FACTS = (("nginx", "nginx.proxy"), ("apache2", "apache.proxy"), ("httpd", "apache.proxy"),
                ("haproxy", "haproxy.proxy"))


def _server_name(x: dict) -> str:
    names = _listener_names(x)
    return next((k for k, _ in _PROXY_FACTS if k in names), "the web server")


def _image_base(image: str) -> str:
    """'docker.io/library/traefik:v3.1@sha256:...' -> 'traefik'."""
    last = (image or "").lower().split("@", 1)[0].rsplit("/", 1)[-1]
    return last.split(":", 1)[0]


def _proxy_routes(proxy: dict, c: dict) -> tuple:
    """Whether a published container routes requests to container c: ('label', why) when c carries the proxy's own
    routing configuration, ('no', why) when a proxy that routes only by such configuration finds none on c,
    ('maybe', why) otherwise (any other image: what it forwards to is not read)."""
    base = _image_base(proxy.get("image") or "")
    full = (proxy.get("image") or "").lower()
    mine, theirs = set(c.get("routing") or []), set(proxy.get("routing") or [])
    if base == "traefik":
        if "traefik.enable=true" in mine or "traefik.router" in mine:
            return "label", "Traefik labels"
        if "traefik.enable=false" in mine:
            return "no", "Traefik is disabled on it by label"
        if "exposedbydefault=false" in theirs:
            return "no", "Traefik routes only containers with traefik.enable=true, and it has none"
        return "maybe", "Traefik exposes every container on its networks unless exposedByDefault is false"
    if "caddy-docker-proxy" in full:
        return ("label", "caddy labels") if "caddy" in mine else ("no", "caddy-docker-proxy routes only containers "
                                                                        "with caddy labels, and it has none")
    if base in ("nginx-proxy", "docker-gen") or full.endswith(("nginxproxy/nginx-proxy", "jwilder/nginx-proxy")):
        return ("label", "VIRTUAL_HOST") if "virtual_host" in mine else ("no", "nginx-proxy routes only containers "
                                                                              "with VIRTUAL_HOST, and it has none")
    return "maybe", ""


def _listener_names(x: dict) -> set:
    exe = (x.get("exe") or "").replace(" (deleted)", "")
    return {n.lower() for n in (exe.rsplit("/", 1)[-1], x.get("process") or "", x.get("package") or "") if n}


def _service_ports(names: set, table: dict) -> Optional[set]:
    """The usual ports of a service matched by name; None when the table does not know it."""
    out = set()
    for pat, ports in table.items():
        if _matches(names, [pat]):
            out |= set(ports)
    return out or None


_KERNEL_PREFIX = re.compile(r"has been resolved:\s*([^\s:][^:\n]{0,60}?):\s*(?:([^\s:][^:\n]{0,40}?):)?")


@lru_cache(maxsize=1)
def _data() -> dict:
    """data/attack_paths.json, read once per process (it was read for every finding)."""
    from .inventory import _load
    return _load("attack_paths.json")


@lru_cache(maxsize=1)
def _client_side_table() -> tuple:
    """(service names, what, compiled client patterns, compiled server patterns) from data/attack_paths.json."""
    out = []
    for key, e in (_data().get("client_side") or {}).items():
        if key.startswith("_") or not isinstance(e, dict):
            continue
        out.append(([key], e.get("what") or key, [re.compile(p, re.I) for p in e.get("client") or []],
                    [re.compile(p, re.I) for p in e.get("server") or []]))
    return tuple(out)


def client_side(names: set, summary: Optional[str]) -> Optional[str]:
    """What client a flaw is in, when its description names only the client of a service whose package also ships
    the server (an OpenSSH client flaw matched by version on openssh-server): None otherwise."""
    if not summary:
        return None
    for keys, what, client, server in _client_side_table():
        if _matches(names, keys) and any(p.search(summary) for p in client) and \
                not any(p.search(summary) for p in server):
            return what
    return None


@lru_cache(maxsize=1)
def _kernel_tables() -> tuple:
    """(compiled subsystem lists by kind, network modules with their compiled patterns)."""
    from .inventory import _load
    d = _data()
    kinds = tuple((k, [re.compile(p, re.I) for p in d.get(f"kernel_{k}_subsystems") or []])
                  for k in ("remote", "adjacent", "local"))
    ks = _load("kernel_subsystems.json")
    mods = [(m["module"], [re.compile(p, re.I) for p in m["patterns"]])
            for m in (ks.get("autoload_modules") or []) + (ks.get("network_modules") or [])]
    return kinds, mods


@lru_cache(maxsize=16384)
def kernel_subsystem(summary: str) -> tuple:
    """(subsystem, 'remote' | 'local' | 'adjacent' | None) from a kernel CNA description ('In the Linux kernel, the
    following vulnerability has been resolved: drm/amd/display: ...'). None when it does not parse or the
    subsystem is in neither list: then the CVSS vector stands. Lists: data/attack_paths.json."""
    m = _KERNEL_PREFIX.search(summary or "")
    if not m:
        return "", None
    first = m.group(1).strip()
    sub = first + (": " + m.group(2).strip() if m.group(2) else "")
    for kind, pats in _kernel_tables()[0]:
        if any(p.fullmatch(sub) or p.fullmatch(first) for p in pats):
            return sub, kind
    return sub, None


def kernel_fix_prefix(summary: str) -> str:
    """The subsystem path a kernel CNA description gives its fix ('net: rds:', 'ipv6:'), or '' when the description
    has another format. A module is attributed from this path only: the rest of the text may name any module in
    passing (a caller, a related driver) and must not move a flaw into it."""
    m = _KERNEL_PREFIX.search(summary or "")
    if not m:
        return ""
    return m.group(1).strip() + ":" + (" " + m.group(2).strip() + ":" if m.group(2) else "")


@lru_cache(maxsize=16384)
def kernel_modules_named(summary: str) -> tuple:
    """Network modules the fix's subsystem path names (data/kernel_subsystems.json); () when the description has
    no such path, so nothing is gated on a passing mention."""
    prefix = kernel_fix_prefix(summary)
    if not prefix:
        return ()
    return tuple(name for name, pats in _kernel_tables()[1] if any(p.search(prefix) for p in pats))


_PHP_BRANCH = re.compile(r"^php(\d)\.?(\d)(?:[-.]|$)")


def version_shown(host, comp) -> Optional[str]:
    """A note when the component names its version to anyone who asks (nginx server_tokens, PHP expose_php), so a
    scanner matches a version-based CVE from the banner without probing; None otherwise or when not collected."""
    f = loads(host["facts"], {}) or {}
    if comp is None or comp["class"] not in ("package", "source-build"):
        return None
    names = component_names(comp)
    if any(n == "nginx" or n.startswith("nginx-") for n in names) and f.get("nginx.server_tokens") in ("on", "some"):
        where = "" if f["nginx.server_tokens"] == "on" else " (in some server blocks)"
        return ("nginx names its version in the Server header and error pages (server_tokens on)" + where +
                ": scanners match this CVE from the banner, without probing")
    branch = php_branch(comp)
    if branch is not None:
        shown = dict(p.split("=", 1) for p in str(f.get("php.expose_php") or "").split() if "=" in p)
        if shown.get(branch) == "on":
            return ("PHP names its version in the X-Powered-By header (expose_php = On): scanners match this CVE "
                    "from the banner, without probing")
    return None


def php_branch(comp) -> Optional[str]:
    """'8.3' for php8.3-fpm / php83-php-fpm / source php8.3; '5' for Debian's php5 packages; 'default' for an
    unversioned php package; None if not PHP."""
    for n in (comp["source_name"], comp["name"]):
        n = (n or "").lower()
        m = _PHP_BRANCH.match(n) or re.match(r"^php(\d)(\d)-php", n)
        if m:
            return f"{m.group(1)}.{m.group(2)}"
    for n in (comp["source_name"], comp["name"]):
        m = re.match(r"^php(\d)(?:-|$)", (n or "").lower())   # Debian's php5, php5-fpm: the major version only
        if m:
            return m.group(1)
    for n in (comp["source_name"], comp["name"]):
        if (n or "").lower() == "php" or (n or "").lower().startswith("php-"):
            return "default"
    return None


def _fcgi_key(addr: str) -> str:
    """'unix:/run/php/x.sock' and '/run/php/x.sock' -> the path; '127.0.0.1:9000', '[::1]:9000', '9000' -> ':9000'."""
    a = addr.strip()
    if a.startswith("unix:"):
        a = a[5:]
    if a.startswith("/"):
        return "/run/" + a[len("/var/run/"):] if a.startswith("/var/run/") else a  # /var/run is /run
    return ":" + a.rsplit(":", 1)[-1]


_SOCK_BRANCH = re.compile(r"php-?(\d)\.?(\d)(?!\d)")
_DEFAULT_SOCKS = ("php-fpm.sock", "php-fpm", "www.sock")


def _target_branches(target: str, pools: dict) -> list:
    """[(branch, status)] a fastcgi_pass target reaches: the pool listening there; else the branch the socket path
    names (php8.1-fpm.sock, remi's php81); else, for the distribution's default socket (php-fpm.sock, an
    alternatives link), the only pool that is up. [] when it cannot be mapped."""
    if target in ("unresolved", "variable"):
        return []
    key = _fcgi_key(target)
    if key in pools:
        return pools[key]
    if key.startswith("/"):
        m = _SOCK_BRANCH.search(key)
        if m:
            return [(f"{m.group(1)}.{m.group(2)}", "")]
        if key.rsplit("/", 1)[-1] in _DEFAULT_SOCKS:
            up = {v for lst in pools.values() for v, st in lst if st == "up"}
            if len(up) == 1:
                return [(up.pop(), "up")]
    return []


_GLOBAL_WHAT = {"npm-global": ("installed with npm -g", ("node", "nodejs")),
                "pipx": ("in a pipx environment", ("python",)),
                "pip-user": ("installed with pip --user", ("python",)),
                "cargo-install": ("built by cargo install", ())}


def _global_install_of(comp) -> Optional[str]:
    if comp["class"] != "ecosystem" or "extra" not in comp.keys() or not comp["extra"]:
        return None
    ex = comp["extra"] if isinstance(comp["extra"], dict) else loads(comp["extra"], {}) or {}
    return ex.get("install") if ex.get("install") in _GLOBAL_WHAT else None


def _global_reach(host, comp, install: str, src: str) -> tuple:
    """A tool installed for the whole host or a user (npm -g, pipx, pip --user, cargo install), or a dependency it
    runs with. Its code runs when someone invokes it; it is open to the internet only when a public listener runs
    from where it is installed, or runs its runtime (node, python), which may have loaded it."""
    how, runtimes = _GLOBAL_WHAT[install]
    path = comp["path"] or ""
    root = path.split("/node_modules/", 1)[0] + "/node_modules" if "/node_modules/" in path else path
    what = f"a package {how} ({root})"
    e = host_exposure(host["facts"])
    if e["derived"] == "unknown":
        return "unverified", f"{what} on an internet-facing host (listeners not collected)"
    cands = [x for x in e["listeners"] if x["reach"] == "public" or (src == "label" and x["reach"] == "private")]
    for x in cands:
        exe = (x.get("exe") or "").replace(" (deleted)", "")
        if root and exe.startswith(root.rstrip("/") + "/"):
            return "unverified", f"{what}: a public listener runs from there ({describe(x)})"
    for x in cands:
        if any(n.startswith(r) for n in _listener_names(x) for r in runtimes):
            return "unverified", f"{what}: a public listener runs {sorted(_listener_names(x))[0]}, which may have " \
                                 f"loaded it ({describe(x)})"
    return "conditional", (f"{what}: its code runs when a user or a job invokes it; no public listener runs from "
                           "there or runs its runtime")


def _not_served(host, path: str, web: list) -> Optional[str]:
    """Why no public web server serves the files at path, or None when one may: nginx is the only public web server,
    its document roots are all read (root, alias, a fixed SCRIPT_FILENAME), and none is the directory, inside it
    (its public/) or above it."""
    f = loads(host["facts"], {}) or {}
    roots = f.get("nginx.roots")
    if roots is None or not path.startswith("/"):
        return None  # an older collector, or no place to compare
    if any("nginx" not in _listener_names(x) for x in web):
        return None  # another web server listens too: its document roots are not read
    roots = str(roots).split()
    if "variable" in roots:
        return None
    p = path.rstrip("/") or "/"
    for r in roots:
        if r == "/" or p == r or p.startswith(r + "/") or r.startswith(p + "/"):
            return None
    shown = " ".join(roots[:4]) + (" ..." if len(roots) > 4 else "")
    return (f"no document root nginx serves contains it (nginx serves {shown or 'no files'}): its files cannot be "
            "requested")


_GATE_WORDS = {"basic": "a password (auth_basic)", "request": "a login checked by another service (auth_request)",
               "allow": "an address on its allow list (allow ... deny all)"}


def _gated(host, path: str, web: list) -> Optional[str]:
    """What nginx asks before it serves the files at path (every file it serves, for path None), or None when anyone
    may request them: nginx is the only public web server, and every server block whose root covers the path
    guards all of it (nginx.gates)."""
    f = loads(host["facts"], {}) or {}
    gates, roots = f.get("nginx.gates"), f.get("nginx.roots")
    if not gates or roots is None or (path is not None and not path.startswith("/")):
        return None
    if any("nginx" not in _listener_names(x) for x in web):
        return None
    roots = str(roots).split()
    if "variable" in roots:
        return None
    if path is None:
        covering = roots
    else:
        p = path.rstrip("/") or "/"
        covering = [r for r in roots if r == "/" or p == r or p.startswith(r + "/") or r.startswith(p + "/")]
    by_root = {}
    for g in str(gates).split():
        r, _, kinds = g.rpartition("=")
        by_root.setdefault(r, []).append(set(kinds.split("+")))
    need = set()
    for r in covering:
        if r not in by_root:
            return None   # served through an alias or a script path: who may request it is not known
        for kinds in by_root[r]:
            kinds &= set(_GATE_WORDS)
            if not kinds:
                return None
            need |= kinds
    if not covering or not need:
        return None
    return " or ".join(_GATE_WORDS[k] for k in sorted(need))


def _spoofed(host, path: str) -> str:
    """A note when an nginx allow list in front of path would have counted, but nginx takes the client's address
    from a header any client can set (nginx.gates 'allow-spoofable'); '' otherwise."""
    f = loads(host["facts"], {}) or {}
    p = path.rstrip("/") or "/"
    hit = False
    for g in str(f.get("nginx.gates") or "").split():
        r, _, kinds = g.rpartition("=")
        if "allow-spoofable" in kinds.split("+") and (r == "/" or p == r or p.startswith(r + "/")
                                                      or r.startswith(p + "/")):
            hit = True
    return (" (its nginx allow list does not count: nginx takes the client's address from a header any client can "
            "set, set_real_ip_from trusting almost every address)") if hit else ""


def _app_reach(host, comp, prof: dict, src: str, data: dict) -> tuple:
    """A web application found by its profile (data/apps), or one of its extensions. Every file under the site's
    root can be requested directly, so an installed extension counts whether or not it is enabled."""
    ext = comp["class"] == "ecosystem"
    what = prof.get("what") or f"{'an extension of ' if ext else ''}{prof.get('title') or prof['app']}"
    e = host_exposure(host["facts"])
    if e["derived"] == "unknown":
        return "unverified", f"{what} on an internet-facing host (listeners not collected)"
    cands = [x for x in e["listeners"] if x["reach"] == "public" or (src == "label" and x["reach"] == "private")]
    anon = [x for x in cands if not (x.get("exe") or x.get("process") or x.get("package"))]
    web = [x for x in cands if (x.get("proto") == "tcp" or x.get("port") == 443) and (
        _listener_names(x) & set(data.get("web_servers") or []) or (x in anon and x.get("port") in
                                                                       set(data.get("web_ports") or [])))]
    if not web:
        return "unreachable", f"{what}, but no public web listener serves it"
    off = _not_served(host, prof.get("root") or comp["path"] or "", web)
    if off:
        return "unreachable", f"{what}, but {off}"
    gate = _gated(host, prof.get("root") or comp["path"] or "", web)
    if gate:
        return "conditional", (f"{what}, but nginx serves it only to a client with {gate}: reachable without "
                               "authentication only through a flaw in that check, or with stolen credentials")
    if prof.get("runtime") != "php":
        return "unverified", f"{what} under a public web listener ({describe(web[0])}); how it is served is not known"
    php = _php_wiring(host, comp, set(), web, branch="default")
    if php is None:
        return "unverified", (f"{what} under a public web listener ({describe(web[0])}); whether PHP runs behind it "
                              "is not known")
    if php[0]:
        return "reachable", (f"{what}, on a host whose public web listener ({describe(web[0])}) hands PHP on: "
                             f"{php[1]}{_spoofed(host, prof.get('root') or comp['path'] or '')}")
    return "unreachable", f"{what}, but {php[1]}"


def _build_prefix(path: str) -> Optional[str]:
    """The install prefix of a program or of php-fpm's configuration: /opt/php-b for /opt/php-b/bin/php,
    /opt/php-b/sbin/php-fpm or /opt/php-b/etc/php-fpm.conf; None when the path does not say (/etc/php-fpm.conf)."""
    if not path or not path.startswith("/") or path.startswith("/etc/"):
        return None
    parts = path.rstrip("/").split("/")
    for marker in ("bin", "sbin", "etc"):
        if marker in parts[2:]:
            i = len(parts) - 1 - parts[::-1].index(marker)
            if i >= 2:
                return "/".join(parts[:i])
    return None


def _fpm_build(host, comp) -> Optional[tuple]:
    """For PHP built from source: (False, why) when php-fpm masters are known to run and none is from this build's
    prefix, so no FastCGI request reaches it (an older build left on disk next to the one that runs, #117). None
    when the facts cannot say: not a source build, no masters reported, a master whose prefix is not visible."""
    if comp["class"] != "source-build":
        return None
    mine = _build_prefix((comp["path"] or "") if "path" in comp.keys() else "")
    f = loads(host["facts"], {}) or {}
    masters = str(f.get("php.fpm_masters") or "").split()
    if mine is None or not masters:
        return None
    seen = []
    for m in masters:
        exe, _, conf = m.partition("|")
        pre = _build_prefix(exe if exe != "-" else "") or _build_prefix(conf if conf != "-" else "")
        if pre is None:
            return None   # a master from the distribution or a hidden path: it might still be this build
        if pre == mine:
            return None
        seen.append(pre)
    return False, (f"no running php-fpm is from this build ({mine}): the php-fpm running is from "
                   f"{', '.join(sorted(set(seen)))}, and FastCGI requests reach that one")


_APACHE = {"apache2", "httpd", "apache"}


def _branch_name(v: str) -> str:
    """'8.3' -> 'PHP 8.3'; '@/opt/php-b' -> 'the php-fpm built in /opt/php-b'."""
    return f"the php-fpm built in {v[1:]}" if v.startswith("@") else f"PHP {v}"


def _php_wiring(host, comp, names: set, web: list, branch: Optional[str] = None) -> Optional[tuple]:
    """For a PHP component behind nginx or Apache: is its branch the one the web server hands requests to
    (fastcgi_pass, an Apache proxy: handler or ProxyPassMatch to fcgi:// -> php-fpm pool; mod_php in Apache)?
    A pool of a php-fpm built from source is named by its build ('@/opt/php-b'), and a source build of PHP is
    matched by its own prefix. None when the facts cannot say (older collector, another web server in front, an
    unresolved target). branch 'default' asks whether any branch is handed requests (a PHP application)."""
    branch = branch or php_branch(comp)
    if branch is None:
        return None
    f = loads(host["facts"], {}) or {}
    servers = set()
    for x in web:
        n = _listener_names(x)
        if "nginx" in n:
            servers.add("nginx")
        elif n & _APACHE:
            servers.add("apache")
        elif n:
            return None  # another web server (lighttpd, ...) listens too: its wiring is not read
    if "nginx" in servers and ("nginx.upstreams" not in f or not int(str(f.get("nginx.conf_files") or 0) or 0)):
        return None  # collected before nginx wiring was reported
    # Apache's wiring counts when it is public, or runs behind nginx (a proxy to it on loopback)
    apache_runs = "apache" in servers or any(_listener_names(x) & _APACHE
                                             for x in host_exposure(host["facts"])["listeners"])
    apache_read = "apache.fastcgi" in f and bool(str(f.get("apache.conf_dirs") or "").strip())
    if "apache" in servers and not apache_read:
        return None  # an older collector, or Apache's configuration not found: its wiring is not known
    if not servers:
        return None
    targets: list = []
    who = []
    if "nginx" in servers:
        kinds = set(str(f.get("nginx.upstreams") or "").split())
        if "incomplete" in kinds and "fastcgi" not in kinds:
            return None   # the collector read only part of nginx's configuration (collector.truncated)
        kinds.discard("incomplete")
        if "fastcgi" in kinds:
            targets += str(f.get("nginx.fastcgi") or "").split()
        who.append("nginx")
        if not apache_runs and "fastcgi" not in kinds:
            how = ", ".join(sorted(kinds)) or "static files only"
            return False, f"nginx passes no request to FastCGI ({how}): no PHP runs behind it"
    modules = []
    if apache_runs and apache_read:
        targets += [t for t in str(f.get("apache.fastcgi") or "").split() if t not in targets]
        modules = str(f.get("apache.php_modules") or "").split()
        who.append("Apache")
    server = " and ".join(who)
    if not targets and not modules:
        return False, f"{server} hands no request to PHP (no FastCGI target, no mod_php): no PHP runs behind it"
    stale = _fpm_build(host, comp)
    if stale is not None:
        return stale
    pools: dict = {}
    for p in str(f.get("php.fpm_pools") or "").split():
        parts = p.split("|")
        if len(parts) >= 2:
            pools.setdefault(_fcgi_key(parts[1]), []).append((parts[0], parts[2] if len(parts) > 2 else ""))
    reach = {t: _target_branches(t, pools) for t in targets}
    for m in modules:
        if "." in m:
            reach[f"mod_php {m}"] = [(m, "up")]
        elif branch == "default" or (m.isdigit() and branch.startswith(m + ".")):
            reach[f"mod_php {m}"] = [(branch, "up")]
        else:
            reach[f"mod_php {m}"] = []   # libphp7.so, libphp.so: which branch is not named
    fronted = {v for lst in reach.values() for v, _ in lst}
    unresolved = [t for t, lst in reach.items() if not lst]
    shown = " ".join(list(reach)[:3])
    # a PHP built from source answers through the pools its own php-fpm declares ('@PREFIX'), when those are known
    if comp["class"] == "source-build" and any(v.startswith("@") for v in fronted):
        pre = _build_prefix((comp["path"] or "") if "path" in comp.keys() else "")
        if pre:
            branch = "@" + pre
    if branch in fronted or (branch == "default" and fronted):
        mine = [(t, st) for t, lst in reach.items() for v, st in lst if branch in (v, "default")]
        why = (f"{server} passes PHP requests to this branch's php-fpm ({' '.join(t for t, _ in mine[:3]) or shown})"
               if not all(t.startswith("mod_php") for t, _ in mine) else f"Apache runs this branch itself (mod_php)")
        if mine and all(st == "down" for _, st in mine):
            # wired in the configuration, but nothing listens there: no request reaches PHP (owner, 2026-12-06).
            # Starting the pool makes it reachable on the next collection
            return False, (why + "; but its pool was not running when collected, so no request reaches it "
                           "(starting php-fpm for this branch makes it reachable)")
        return True, why
    if unresolved:
        return None  # a target we cannot map to a pool may be this branch
    return False, (f"{server} passes PHP requests only to {', '.join(_branch_name(v) for v in sorted(fronted)) or '?'} "
                   f"({shown}); this is {_branch_name(branch)}")
