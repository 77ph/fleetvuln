"""Security fuzzer for the fleetvuln API/UI (stdlib only).

Run:  python3 tests/fuzz_api.py [--iterations N] [--seed S]

Threat model exercised:
  * a compromised fleet host (inventory token) pushing crafted inventory that is later rendered in the UI;
  * any network client without a token or with a weaker token than a route needs;
  * malformed / hostile HTTP (bad Content-Length, slow clients, oversized input);
  * hostile collector output reaching the parser (crashes, catastrophic regex backtracking).

Exit status 0 when no oracle fired.  Every finding is printed as ``FINDING <class>: <detail>``.
"""
import argparse
import http.client
import json
import os
import random
import re
import socket
import sys
import threading
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import HUMAN, TempDir, load_fixtures, make_db  # noqa: E402

from fleetvuln import auth, config, inventory  # noqa: E402
from fleetvuln.api.server import ROUTES, make_server  # noqa: E402
from fleetvuln.db import SYSTEM  # noqa: E402

FINDINGS: list = []
MARK = "fvXSS"
XSS = [f"<script>{MARK}1</script>", f"\"><img src=x onerror={MARK}2>", f"'><svg onload={MARK}3>",
       f"javascript:{MARK}4", f"</textarea><script>{MARK}5</script>", f"{{{{{MARK}6}}}}"]
NASTY = ["", " ", "0", "-1", "99999999999999999999", "1e309", "NaN", "null", "true", "[]", "{}", "../" * 8 + "etc/passwd",
         "%00", "\x00", "\r\nX-Injected: 1", "'; DROP TABLE findings; --", "\" OR 1=1 --", "*", "%", "_",
         "A" * 10000, "‮\u0000\ud800".encode("utf-8", "surrogatepass").decode("utf-8", "replace"), "😀" * 100,
         "${jndi:ldap://x}", "$(id)", "`id`", "|id", ";id", *XSS]


def finding(cls: str, detail: str) -> None:
    key = (cls, detail[:160])
    if key not in {(c, d[:160]) for c, d in FINDINGS}:
        FINDINGS.append((cls, detail))
        print(f"FINDING {cls}: {detail}", flush=True)


class Target:
    def __init__(self):
        self._td = TempDir()
        self.tmp = self._td.__enter__()
        self.db = make_db(self.tmp)
        load_fixtures(self.db, self.tmp)
        config.apply(self.db, {"feeds": {k: {"enabled": False} for k in ("osv", "nvd", "kev", "epss", "local")}}, HUMAN)
        self.tokens = {"none": None,
                       "inventory": auth.create_token(self.db, "push", ["inventory"], "system", SYSTEM),
                       "read": auth.create_token(self.db, "ro", ["read"], "human", SYSTEM),
                       "agent": auth.create_token(self.db, "agent", ["agent"], "ai", SYSTEM),
                       "admin": auth.create_token(self.db, "admin", ["admin"], "human", SYSTEM)}
        self.srv = make_server(self.db, self.tmp, "127.0.0.1:0")
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self._td.__exit__()

    def call(self, method, path, body=None, token=None, headers=None, timeout=10):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        h = dict(headers or {})
        if token:
            h["Authorization"] = f"Bearer {token}"
        data = body if isinstance(body, (bytes, str)) or body is None else json.dumps(body)
        t0 = time.time()
        try:
            c.request(method, path, body=data, headers=h)
            r = c.getresponse()
            payload = r.read()
            return r.status, payload, dict(r.getheaders()), time.time() - t0
        finally:
            c.close()

    def ui_session(self, token):
        st, _, hdrs, _ = self.call("POST", "/ui/login", urllib.parse.urlencode({"token": token}),
                                   headers={"Content-Type": "application/x-www-form-urlencoded"})
        cookie = hdrs.get("Set-Cookie", "").split(";")[0]
        return cookie


# ----------------------------------------------------------------------------- 1. stored XSS via every input channel
def stored_xss(t: Target, rnd: random.Random) -> None:
    lines = ["#fleetvuln-inventory 1", "M\tmachine_id\txss-mid", f"M\thostname\txss{XSS[0]}",
             f"M\tos.id\tdebian", "M\tos.version_id\t12", f"M\tos.pretty\tDebian {XSS[1]}",
             f"M\tkernel.release\t6.1.0{XSS[2]}", f"M\tfact.note\t{XSS[4]}"]
    for i, x in enumerate(XSS):
        lines.append(f"P\tdeb\tpkg{i}{x}\t1.0-{x}\tsrc{x}\tamd64")
        lines.append(f"B\tnginx\t/opt/n{i}/{x}\t-\tnginx version: nginx/1.0.{i} {x}")
        lines.append(f"C\tcomp{x}\t1.{i}\t/opt/c{x}\tcpe:{x}\tmanual {x}\tsource-build")
        lines.append(f"W\twarn {x}")
    st, body, _, _ = t.call("POST", "/api/v1/inventory", "\n".join(lines) + "\n", t.tokens["inventory"],
                            {"Content-Type": "text/plain"})
    if st != 200:
        finding("setup", f"xss inventory rejected: {st} {body[:200]!r}")
    host = json.loads(body).get("host_id", "") if st == 200 else ""
    hid = urllib.parse.quote(host, safe="")
    ag = t.tokens["agent"]
    t.call("PUT", f"/api/v1/hosts/{hid}", {"labels": {f"l{XSS[1]}": XSS[0]}, "groups": [XSS[2]],
                                           "notes": XSS[4], "owner": XSS[3]}, ag)
    t.call("POST", "/api/v1/mitigations", {"scope": {"hosts": [host]}, "kind": "compensating", "description": XSS[0],
                                           "reason": XSS[1], "exposure": "reduced"}, ag)
    t.call("POST", "/api/v1/escalations", {"host": host, "reason": XSS[1], "summary": XSS[0]}, ag)
    from fleetvuln.correlate.runner import correlate
    correlate(t.db)
    st, body, _, _ = t.call("GET", "/api/v1/findings?limit=50", token=t.tokens["read"])
    fids = [f["id"] for f in json.loads(body).get("items", [])] if st == 200 else []
    for fid in fids[:3]:
        t.call("POST", f"/api/v1/findings/{fid}/triage", {"applicability": "applicable", "rationale": {
            "checks": [{"check": XSS[0], "result": XSS[1], "evidence": XSS[2]}], "conclusion": XSS[4]}}, ag)
        t.call("POST", f"/api/v1/findings/{fid}/transition", {"to": "deferred", "reason": XSS[0]}, ag)
    cookie = t.ui_session(t.tokens["admin"])
    if not cookie:
        finding("setup", "UI login failed")
        return
    pages = ["/ui", "/ui/hosts", f"/ui/hosts/{hid}", "/ui/findings", "/ui/findings?open=1", "/ui/coverage",
             "/ui/policy", "/ui/audit"] + [f"/ui/findings/{fid}" for fid in fids[:5]]
    pages += [f"/ui/findings?q={urllib.parse.quote(x)}" for x in XSS] + [f"/ui/hosts?q={urllib.parse.quote(XSS[0])}"]
    for p in pages:
        st, body, hdrs, _ = t.call("GET", p, headers={"Cookie": cookie})
        text = body.decode("utf-8", "replace")
        if st >= 500:
            finding("ui-5xx", f"{p} -> {st}")
        # only *unescaped* markup is a finding; escaped text such as '&lt;img ... onerror=' is inert
        for raw in (f"<script>{MARK}", f"<img src=x onerror={MARK}", f"<svg onload={MARK}", f"href=\"javascript:{MARK}",
                    f"href='javascript:{MARK}", f"src=\"javascript:{MARK}"):
            if raw in text:
                finding("stored-xss", f"{p} renders unescaped {raw!r}")
        if "text/html" in hdrs.get("Content-Type", "") and "Content-Security-Policy" not in hdrs:
            finding("headers", f"{p}: HTML without CSP")


# ----------------------------------------------------------------------------- 2. route fuzz + authz oracle
def fill(pattern: str, rnd: random.Random) -> str:
    def rep(_m):
        return urllib.parse.quote(rnd.choice(NASTY + ["1", "2", "legacy", "CVE-2099-0001"]), safe="")
    return re.sub(r"\{[a-z_]+\}", rep, pattern)


def rand_json(rnd: random.Random, depth=0):
    k = rnd.randrange(8) if depth < 4 else rnd.randrange(2)
    if k == 0:
        return rnd.choice(NASTY)
    if k == 1:
        return rnd.choice([0, -1, 2 ** 63, -2 ** 63, 1.5, 1e308, True, False, None])
    if k == 2:
        return [rand_json(rnd, depth + 1) for _ in range(rnd.randrange(4))]
    if k in (3, 4, 5, 6, 7):
        keys = ["to", "reason", "applicability", "rationale", "checks", "conclusion", "scope", "hosts", "vulns",
                "labels", "groups", "full", "miss", "ids", "state", "review_at", "force", "description", "kind",
                "exposure", "defaults", "rules", "token", "host", "name", "version", "components", "mode"]
        return {rnd.choice(keys + NASTY[:6]): rand_json(rnd, depth + 1) for _ in range(rnd.randrange(5))}


SCOPE_RANK = {"read": {"read", "agent", "admin"}, "agent": {"agent", "admin"}, "admin": {"admin"},
              "inventory": {"inventory", "agent", "admin"}}


def route_fuzz(t: Target, rnd: random.Random, iterations: int) -> None:
    for i in range(iterations):
        r = rnd.choice(ROUTES)
        tk_name = rnd.choice(list(t.tokens))
        tok = t.tokens[tk_name]
        path = fill(r["pattern"], rnd)
        q = {rnd.choice(["limit", "cursor", "host", "vuln", "state", "priority", "since", "q", "full", "all", "verdict",
                         "group", "label", "component", "open"]): rnd.choice(NASTY) for _ in range(rnd.randrange(4))}
        qs = urllib.parse.urlencode(q)
        body = None
        hdrs = {}
        if r["method"] in ("POST", "PUT"):
            if rnd.random() < 0.15:
                body = rnd.choice([b"\xff\xfe\x00", b"{" * 5000, b"[" * 100000, b"not json", b"{\"a\":" + b"1" * 100000 + b"}"])
            else:
                body = json.dumps(rand_json(rnd))
            hdrs["Content-Type"] = rnd.choice(["application/json", "text/plain", "application/x-www-form-urlencoded", ""])
        if rnd.random() < 0.2:
            hdrs["Idempotency-Key"] = rnd.choice(NASTY[:12])
        seq_before = t.db.current_seq()
        try:
            st, payload, h, dt = t.call(r["method"], path + ("?" + qs if qs else ""), body, tok, hdrs, timeout=20)
        except Exception as e:  # noqa: BLE001
            finding("transport", f"{r['method']} {r['pattern']} token={tk_name}: {type(e).__name__}: {e}")
            continue
        text = payload.decode("utf-8", "replace")
        where = f"{r['method']} {r['pattern']} token={tk_name}"
        if st >= 500:
            finding("5xx", f"{where} -> {st} {text[:160]}")
        if "Traceback" in text or 'File "/' in text:
            finding("leak", f"{where}: traceback in response")
        if dt > 5:
            finding("slow", f"{where}: {dt:.1f}s")
        need = r["scope"]
        if need:
            allowed = tk_name in SCOPE_RANK.get(need, {need})
            # 404/405: the mutated path no longer matched any route, so no handler ran (not a bypass)
            if tk_name == "none" and st not in (401, 404, 405):
                finding("authn", f"{where} without token -> {st}")
            elif not allowed and st not in (401, 403, 404, 405):
                finding("authz", f"{where} -> {st} (scope {need} required)")
        if tk_name in ("none", "read", "inventory") and r["method"] == "GET" and t.db.current_seq() != seq_before:
            # POST /cycles runs in a background thread: confirm on a quiet server before reporting
            for _ in range(120):
                if not t.db.one("SELECT 1 FROM cycles WHERE status='running'"):
                    break
                time.sleep(0.5)
            time.sleep(1)
            s0 = t.db.current_seq()
            t.call(r["method"], path + ("?" + qs if qs else ""), body, tok, hdrs, timeout=20)
            if t.db.current_seq() != s0:
                finding("read-mutates", f"{where} changed state (seq {s0} -> {t.db.current_seq()})")


# ----------------------------------------------------------------------------- 3. hostile HTTP
def raw(t: Target, data: bytes, wait: float = 5.0) -> tuple:
    s = socket.create_connection(("127.0.0.1", t.port), timeout=wait)
    try:
        s.sendall(data)
        chunks = []
        t0 = time.time()
        while True:
            try:
                b = s.recv(65536)
            except socket.timeout:
                return b"".join(chunks), "timeout", time.time() - t0
            if not b:
                return b"".join(chunks), "closed", time.time() - t0
            chunks.append(b)
    finally:
        s.close()


def hostile_http(t: Target) -> None:
    cases = {
        "negative content-length": b"POST /api/v1/inventory HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\n\r\nabc",
        "non-numeric content-length": b"POST /api/v1/inventory HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n",
        "huge content-length, no token": b"POST /api/v1/inventory HTTP/1.1\r\nHost: x\r\nContent-Length: 60000000\r\n\r\n"
                                         + b"A" * 1000,
        "NUL in path": b"GET /api/v1/hosts/\x00 HTTP/1.1\r\nHost: x\r\n\r\n",
        "very long URL": b"GET /api/v1/hosts?" + b"a=" + b"A" * 200000 + b" HTTP/1.1\r\nHost: x\r\n\r\n",
        "many headers": b"GET /api/v1/health HTTP/1.1\r\n" + b"".join(b"X-%d: y\r\n" % i for i in range(500)) + b"\r\n",
        "CRLF in query": b"GET /ui/login?next=%0d%0aSet-Cookie:%20x=1 HTTP/1.1\r\nHost: x\r\n\r\n",
        "open redirect": b"GET /ui/login?next=https://evil.example/ HTTP/1.1\r\nHost: x\r\n\r\n",
    }
    for name, data in cases.items():
        resp, how, dt = raw(t, data, wait=8)
        head = resp.split(b"\r\n\r\n", 1)[0].decode("latin-1", "replace")
        status = head.split(" ", 2)[1] if head.startswith("HTTP/") and len(head.split(" ")) > 1 else "?"
        if status.startswith("5"):
            finding("http-5xx", f"{name} -> {head.splitlines()[0]}")
        if how == "timeout" and not resp:
            finding("http-hang", f"{name}: server held the connection without answering ({dt:.0f}s)")
        if b"X-Injected" in resp or b"\r\nSet-Cookie: x=1" in resp:
            finding("header-injection", name)
        if name == "huge content-length, no token" and not status.startswith("4"):
            finding("dos", f"unauthenticated client may stream a large body before auth ({status} {how})")
        loc = re.search(r"(?im)^location:\s*(\S+)", head)
        if loc and re.match(r"(?i)(https?:)?//", loc.group(1)):
            finding("open-redirect", f"{name}: Location {loc.group(1)}")
    # slowloris: a client that never finishes its headers must not hold a thread forever
    s = socket.create_connection(("127.0.0.1", t.port), timeout=5)
    s.sendall(b"GET /api/v1/health HTTP/1.1\r\nHost: x\r\n")
    t0 = time.time()
    s.settimeout(90)
    try:
        s.recv(10)
        dt = time.time() - t0
        if dt > 60:
            finding("slowloris", f"incomplete request held for {dt:.0f}s")
    except socket.timeout:
        finding("slowloris", "incomplete request held open > 90s (no server-side socket timeout)")
    finally:
        s.close()


# ----------------------------------------------------------------------------- 4. collector-output parser
VALID = "\n".join(["#fleetvuln-inventory 1", "M\tmachine_id\tm1", "M\thostname\th1", "M\tos.id\tdebian",
                   "M\tos.version_id\t12", "M\tkernel.release\t6.1.0-28-amd64",
                   "P\tdeb\tlibssl3\t3.0.7-1+deb12u9\topenssl\tamd64",
                   "B\tnginx\t/usr/sbin/nginx\tnginx\tnginx version: nginx/1.29.9 || built with OpenSSL 3.3.1 || "
                   "configure arguments: --with-openssl=/x",
                   "B\topenssl\t/opt/ssl/bin/openssl\t-\tOpenSSL 3.0.7 1 Nov 2022",
                   "C\tfw\t1.0\t/fw\tcpe:2.3:h:x:y\tmanual\tfirmware", "L\tPyPI\trequests\t2.0\t/x", "W\tw"]) + "\n"


def mutate(s: str, rnd: random.Random) -> str:
    lines = s.split("\n")
    for _ in range(rnd.randrange(1, 6)):
        i = rnd.randrange(len(lines))
        op = rnd.randrange(6)
        if op == 0:
            lines[i] = lines[i] + "\t" + rnd.choice(NASTY)
        elif op == 1:
            f = lines[i].split("\t")
            f[rnd.randrange(len(f))] = rnd.choice(NASTY)
            lines[i] = "\t".join(f)
        elif op == 2:
            lines.insert(i, rnd.choice(["P", "B", "C", "L", "M", "W", "X", ""]) + "\t" * rnd.randrange(8))
        elif op == 3:
            lines[i] = lines[i] * rnd.randrange(1, 50)
        elif op == 4 and i > 0:
            del lines[i]
        else:
            lines[i] = "".join(rnd.choice("\t\x00\r ab1.-:/|") for _ in range(rnd.randrange(200)))
    return "\n".join(lines)


def parser_fuzz(t: Target, rnd: random.Random, iterations: int) -> None:
    for i in range(iterations):
        text = mutate(VALID, rnd)
        t0 = time.time()
        try:
            m = inventory.parse_collector_output(text)
            inventory.ingest(t.db, m, SYSTEM, host_id=f"fz{i % 7}")
        except (inventory.InventoryError, ValueError) as e:
            if isinstance(e, ValueError) and not isinstance(e, inventory.InventoryError):
                finding("parser-crash", f"ValueError: {str(e)[:120]}")
        except Exception as e:  # noqa: BLE001
            finding("parser-crash", f"{type(e).__name__}: {str(e)[:160]}")
        if time.time() - t0 > 2:
            finding("parser-slow", f"{time.time() - t0:.1f}s on mutated input")
    # catastrophic backtracking on every known regex
    from fleetvuln.inventory import KNOWN, _EMBEDDED_TLS
    evil = ["1" * 50000 + "x", "1." * 30000 + "!", "a" * 50000, " " * 50000 + "1", "OpenSSL " + "1." * 30000,
            "built with OpenSSL " + "1-" * 30000]
    for name, e in list(KNOWN.items()) + [("embedded", {"regex": _EMBEDDED_TLS.pattern})]:
        rx = re.compile(e.get("regex") or "x^")
        for s in evil:
            t0 = time.time()
            rx.search(s)
            if time.time() - t0 > 0.5:
                finding("redos", f"{name} regex: {time.time() - t0:.1f}s on {s[:20]!r}...")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iterations", type=int, default=3000)
    ap.add_argument("--seed", type=int, default=int(time.time()))
    ap.add_argument("--skip-slow", action="store_true", help="skip the 90 s slow-client probe")
    a = ap.parse_args()
    rnd = random.Random(a.seed)
    print(f"seed {a.seed}", flush=True)
    t = Target()
    try:
        for name, fn in [("stored-xss", lambda: stored_xss(t, rnd)),
                         ("routes", lambda: route_fuzz(t, rnd, a.iterations)),
                         ("parser", lambda: parser_fuzz(t, rnd, a.iterations)),
                         ("http", lambda: hostile_http(t) if not a.skip_slow else None)]:
            t0 = time.time()
            fn()
            print(f"-- {name} done in {time.time() - t0:.0f}s", flush=True)
    finally:
        t.close()
    print(f"{len(FINDINGS)} finding(s)")
    return 1 if FINDINGS else 0


if __name__ == "__main__":
    sys.exit(main())
