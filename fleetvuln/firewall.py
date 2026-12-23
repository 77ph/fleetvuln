"""The host firewall: which listening ports its filter table drops for a new connection from the internet, and
(OUTPUT chain) whether the host's users may connect out: to the internet, and to the cloud metadata service.

The collector sends the filter table as iptables-save prints it (legacy and nft back ends, so ufw and Docker rules
too). Each rule is matched against one packet: a new TCP or UDP connection to a port, from an address on the
internet, on an interface other than loopback. A rule can match it, may match it, or cannot. Every outcome a packet
can reach is collected, following jumps into user chains.

A port is 'filtered' only when every outcome is DROP or REJECT. Any outcome that accepts it makes it 'open'. Anything
the reader does not understand makes it 'unknown', and an unknown port keeps the reach it had. A firewall wrongly
read as closed would hide a reachable flaw, so only the plain cases count.

Native nftables tables (firewalld on RHEL 8+, hand-written nft configurations) are not read. A base chain there can
only drop more, so it never turns a port this reader calls filtered into an open one."""
from __future__ import annotations

import ipaddress
import shlex
from typing import Optional

OPEN, FILTERED, UNKNOWN, RETURN, CONT, END = "open", "filtered", "unknown", "return", "cont", "end"
NO, MAY, YES = 0, 1, 2
NONTERMINAL = {"LOG", "NFLOG", "ULOG", "AUDIT", "TRACE", "MARK", "CONNMARK", "CT", "NOTRACK", "CLASSIFY", "DSCP",
               "TOS", "SECMARK", "CONNSECMARK", "TCPMSS", "TTL", "HL"}
MAX_RULES = 20000
MAX_DEPTH = 30
# processes that receive DNATed traffic: the INPUT chain never sees it (it goes through FORWARD)
DNAT_FRONTS = {"docker-proxy", "kube-proxy"}


def parse(lines: list) -> Optional[dict]:
    """{'policy': {chain: ACCEPT|DROP}, 'chains': {chain: [rule tokens]}} of the *filter table; None when the text
    has none."""
    policy, chains, inside, n = {}, {}, False, 0
    for line in lines:
        line = line.strip()
        if line == "*filter":
            inside = True
            continue
        if not inside:
            continue
        if line == "COMMIT":
            return {"policy": policy, "chains": chains}
        if line.startswith(":"):
            parts = line[1:].split()
            if parts:
                chains.setdefault(parts[0], [])
                if len(parts) > 1 and parts[1] != "-":
                    policy[parts[0]] = parts[1]
        elif line.startswith("-A ") and n < MAX_RULES:
            try:
                tok = shlex.split(line)
            except ValueError:
                tok = ["-A", line.split()[1] if len(line.split()) > 1 else "?", "--unparsed"]
            chains.setdefault(tok[1], []).append(tok[2:])
            n += 1
    return None   # no COMMIT: cut short, not evidence


def _ports(spec: str) -> Optional[list]:
    out = []
    for part in spec.split(","):
        a, sep, b = part.partition(":")
        try:
            lo = int(a) if a else 0
            hi = int(b) if b else (65535 if sep else lo)
        except ValueError:
            return None
        out.append((lo, hi))
    return out


def _dest(spec: str, dst) -> int:
    """NO, MAY or YES: does a -d list (a,b/n) hold the destination? dst None stands for any internet address."""
    nets = []
    for part in spec.split(","):
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            return MAY   # a host name or something else this reader does not resolve
    if dst is not None:
        return YES if any(dst.version == n.version and dst in n for n in nets) else NO
    if any(n.prefixlen == 0 for n in nets):
        return YES
    if all(not n.is_global or n.is_multicast for n in nets):
        return NO   # private, shared, link-local, loopback or multicast ranges only: no internet address in them
    return MAY


def _owner(spec: str, uid: Optional[int]) -> int:
    """NO, MAY or YES: does --uid-owner (a uid, a range a-b, or a name) take this user?"""
    if uid is None:
        return MAY
    a, sep, b = spec.partition("-")
    if not a.isdigit() or (sep and not b.isdigit()):
        return MAY   # a user name: not resolved here
    return YES if int(a) <= uid <= int(b if sep else a) else NO


def _match(rule: list, proto: str, port: int, out: bool = False, dst=None, uid: Optional[int] = None) -> tuple:
    """(NO|MAY|YES, target, is_goto) for a new connection to proto/port from the internet (out False), or from the
    host to dst (an address; None for any internet address) as user uid (out True)."""
    m, target, goto, i, neg = YES, None, False, 0, False
    while i < len(rule):
        t = rule[i]
        nxt = rule[i + 1] if i + 1 < len(rule) else ""
        if t == "!":
            neg = True
            i += 1
            continue
        if t in ("-j", "--jump", "-g", "--goto"):
            target, goto = nxt, t in ("-g", "--goto")
            i += 2
        elif t in ("-p", "--protocol"):
            p = nxt.lower()
            if neg:
                m = min(m, NO if p == proto else MAY)
            elif p not in (proto, "all", "0") and not (p == "6" and proto == "tcp") and not (p == "17" and proto == "udp"):
                return NO, target, goto
            i += 2
        elif t in ("--dport", "--destination-port", "--dports", "--destination-ports"):
            rng = _ports(nxt)
            hit = rng is not None and any(lo <= port <= hi for lo, hi in rng)
            if rng is None:
                m = min(m, MAY)
            elif neg:
                if hit:
                    return NO, target, goto
            elif not hit:
                return NO, target, goto
            i += 2
        elif t in ("-i", "--in-interface"):
            lo = nxt == "lo"
            if neg:
                m = min(m, YES if lo else MAY)
            elif lo:
                return NO, target, goto
            else:
                m = min(m, MAY)
            i += 2
        elif t in ("--ctstate", "--state"):
            states = set(nxt.upper().split(","))
            new = bool(states & {"NEW", "UNTRACKED"})
            if neg:
                if new:
                    return NO, target, goto
            elif not new:
                return NO, target, goto
            i += 2
        elif out and t in ("-d", "--destination"):
            hit = _dest(nxt, dst)
            if hit == MAY:
                m = min(m, MAY)
            elif (hit == YES) == neg:
                return NO, target, goto
            i += 2
        elif out and t in ("-o", "--out-interface"):
            lo = nxt == "lo"
            if neg:
                m = min(m, YES if lo else MAY)
            elif lo:
                return NO, target, goto
            else:
                m = min(m, MAY)
            i += 2
        elif out and t == "--uid-owner":
            hit = _owner(nxt, uid)
            if hit == MAY:
                m = min(m, MAY)
            elif (hit == YES) == neg:
                return NO, target, goto
            i += 2
        elif t in ("-s", "--source", "-d", "--destination"):
            if nxt not in ("0.0.0.0/0", "::/0"):
                m = min(m, MAY)
            i += 2
        elif t in ("-m", "--match"):
            i += 2   # the module's own options follow and are judged one by one
        elif t in ("--comment",):
            i += 2
        elif t == "--syn":
            if neg:
                return NO, target, goto
            i += 1
        elif t in ("-c", "--set-counters"):
            i += 3
        elif t.startswith("-"):
            # a condition this reader does not know (limit, recent, set, addrtype, mark, ...): it may or may not match;
            # its arguments are skipped up to the next option
            m = min(m, MAY)
            i += 1
            while i < len(rule) and not rule[i].startswith("-") and rule[i] != "!":
                i += 1
        else:
            i += 1
        neg = False
    return m, target, goto


def _walk(fw: dict, chain: str, proto: str, port: int, depth: int, memo: dict, **pkt) -> set:
    """The outcomes a packet can reach in a chain: OPEN, FILTERED, UNKNOWN, RETURN (back to the caller) or END (the
    chain ran out: a base chain's policy, a user chain's return)."""
    if chain in memo:
        return memo[chain]
    if depth > MAX_DEPTH:
        return {UNKNOWN}
    memo[chain] = {UNKNOWN}   # a loop back into this chain is not understood
    out, cont = set(), True
    for rule in fw["chains"].get(chain, []):
        if "--unparsed" in rule:
            out.add(UNKNOWN)
            continue
        m, target, goto = _match(rule, proto, port, **pkt)
        if m == NO:
            continue
        if target in (None, ""):
            continue
        if target == "ACCEPT":
            eff = {OPEN}
        elif target in ("DROP", "REJECT"):
            eff = {FILTERED}
        elif target == "RETURN":
            eff = {RETURN}
        elif target in NONTERMINAL:
            eff = {CONT}
        elif target in fw["chains"]:
            sub = _walk(fw, target, proto, port, depth + 1, memo, **pkt)
            eff = set(sub)
            if goto:
                # a goto does not come back here: running out of the target ends this chain too
                eff = {RETURN if x == END else x for x in eff}
            else:
                eff = {CONT if x in (RETURN, END) else x for x in eff}
        else:
            eff = {UNKNOWN}
        out |= eff - {CONT}
        if CONT not in eff and m == YES:
            cont = False
            break
    if cont:
        out.add(END)
    memo[chain] = out
    return out


def port_state(fw: Optional[dict], proto: str, port: int) -> str:
    """filtered, open or unknown for a new connection to proto/port, by the INPUT chain."""
    if fw is None or "INPUT" not in fw["chains"]:
        return UNKNOWN
    out = _walk(fw, "INPUT", proto, port, 0, {})
    pol = fw["policy"].get("INPUT", "ACCEPT")
    out = {(FILTERED if pol == "DROP" else OPEN) if x in (END, RETURN) else x for x in out}
    if out == {FILTERED}:
        return FILTERED
    if OPEN in out:
        return OPEN
    return UNKNOWN


def _outbound(fw: Optional[dict], port: int, dst=None, uid: Optional[int] = None) -> str:
    """filtered, open or unknown for a new TCP connection from the host to dst:port (any internet address for dst
    None) as user uid, by the OUTPUT chain."""
    if fw is None:
        return UNKNOWN
    out = _walk(fw, "OUTPUT", "tcp", port, 0, {}, out=True, dst=dst, uid=uid)
    pol = fw["policy"].get("OUTPUT", "ACCEPT")
    out = {(FILTERED if pol == "DROP" else OPEN) if x in (END, RETURN) else x for x in out}
    if out == {FILTERED}:
        return FILTERED
    if OPEN in out:
        return OPEN
    return UNKNOWN


METADATA = ipaddress.ip_address("169.254.169.254")   # the cloud metadata service (AWS, GCP, Azure, Oracle, Alibaba)
EGRESS_PORTS = (443, 4444)   # the web, and any other port (a reverse shell's)


def egress(fw: Optional[dict], absent: bool, uid: Optional[int] = None) -> list:
    """Words for what the IPv4 OUTPUT chain lets user uid do: 'egress-filtered' (no new connection to the internet,
    web or other), 'egress-web-only' (port 443 but not others), 'metadata-blocked' (not to the metadata service).
    Nothing when it is open or not understood. absent: no IPv4 netfilter table is loaded (nothing filters)."""
    if absent or fw is None:
        return []
    web, other = (_outbound(fw, p, uid=uid) for p in EGRESS_PORTS)
    words = []
    if web == FILTERED and other == FILTERED:
        words.append("egress-filtered")
    elif web == OPEN and other == FILTERED:
        words.append("egress-web-only")
    if _outbound(fw, 80, dst=METADATA, uid=uid) == FILTERED:
        words.append("metadata-blocked")
    return words


def families(address: str) -> set:
    """The address families a listener on this address accepts."""
    a = (address or "").strip("[]")
    if a in ("*", "::", ""):
        return {4, 6}
    return {6} if ":" in a else {4}


def listener_state(x: dict, rulesets: dict, absent: set) -> str:
    """filtered, open, unknown or '' (not judged: a DNAT front, or nothing collected) for one listener. rulesets:
    {family: parsed filter table}; absent: the families whose netfilter tables are not loaded at all (no filtering)."""
    names = {(x.get("process") or "").lower(), (x.get("exe") or "").rsplit("/", 1)[-1].lower()}
    if names & DNAT_FRONTS or not (rulesets or absent):
        return ""
    proto = (x.get("proto") or "").lower()
    if proto not in ("tcp", "udp"):
        return UNKNOWN
    states = set()
    for fam in families(x.get("address") or ""):
        if fam in rulesets:
            states.add(port_state(rulesets[fam], proto, int(x.get("port") or 0)))
        elif fam in absent:
            states.add(OPEN)
        else:
            states.add(UNKNOWN)
    if states == {FILTERED}:
        return FILTERED
    if OPEN in states:
        return OPEN
    return UNKNOWN
