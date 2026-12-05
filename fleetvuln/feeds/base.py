"""Feed plumbing shared by all sources: HTTP fetching (stdlib only, honours
proxies via the usual environment variables, supports file:// mirrors for
air-gapped segments), and the normalized store (R-FEED-3, R-FEED-5).
"""
from __future__ import annotations

import gzip
import hashlib
import io
import os
import random
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Iterable, Optional

from .. import __version__
from ..cvss import cvss3_base, sev_rank, severity_from_score
from ..db import Actor, Database, dumps, loads, now

USER_AGENT = f"fleetvuln/{__version__} (+self-hosted CVE triage)"


MAX_DECOMPRESSED = 1 << 30


class FeedError(RuntimeError):
    pass


class NotModified(FeedError):
    """A conditional request (If-None-Match) found the resource unchanged."""


def backoff_delay(attempt: int, base: float = 2.0, cap: float = 60.0, retry_after: Optional[str] = None) -> float:
    """Exponential backoff with full jitter (attempt 0, 1, 2, ...): uniform(0, min(cap, base * 2**attempt)).

    A server's Retry-After (seconds) is honoured as a floor, capped at 5 minutes.
    """
    delay = random.uniform(0, min(cap, base * (2 ** attempt)))
    if retry_after and retry_after.strip().isdigit():
        delay = max(delay, min(300.0, float(retry_after.strip())))
    return delay


class _RedirectPolicy(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to the same host (or an explicitly allowed one), and never from https to http.

    The feed allow-list names the hosts fleetvuln talks to; an unrestricted redirect would let a compromised or
    misconfigured endpoint send it (and request headers such as an API key) anywhere, or downgrade TLS.
    """

    def __init__(self, allow_hosts=()):
        super().__init__()
        self.allow_hosts = {h.lower() for h in allow_hosts}

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old, new = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        problem = None
        if old.scheme == "https" and new.scheme != "https":
            problem = "downgrades https"
        elif (new.hostname or "").lower() != (old.hostname or "").lower() and \
                (new.hostname or "").lower() not in self.allow_hosts:
            problem = f"leaves {old.hostname} for {new.hostname} (feeds.allow_redirect_hosts)"
        if problem:
            fp.close()
            raise FeedError(f"{req.full_url}: refusing a redirect that {problem}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Fetcher:
    RETRY_HTTP = (408, 425, 429, 500, 502, 503, 504)

    def __init__(self, timeout: int = 60, retries: int = 5, offline: bool = False, sleep=time.sleep,
                 deadline: float = 300.0, clock=time.monotonic, allow_redirect_hosts=()):
        self.opener = urllib.request.build_opener(_RedirectPolicy(allow_redirect_hosts))
        self.timeout = timeout
        self.retries = retries
        self.offline = offline
        self.sleep = sleep  # injectable for tests
        self.deadline = deadline  # total seconds per request including retries: a dead endpoint costs at most this
        self.clock = clock

    def _out_of_time(self, t0: float) -> bool:
        return self.clock() - t0 > self.deadline

    def open(self, url: str, headers: Optional[dict] = None):
        if self.offline and not url.startswith("file:"):
            raise FeedError(f"offline mode: refusing to fetch {url}")
        last: Exception | None = None
        t0 = self.clock()
        for attempt in range(self.retries):
            if attempt and self._out_of_time(t0):
                break
            try:
                req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
                return self.opener.open(req, timeout=self.timeout)
            except urllib.error.HTTPError as e:
                last = e
                if e.code == 304:
                    e.close()
                    raise NotModified(f"{url}: not modified") from e
                retry_after = e.headers.get("Retry-After") if e.headers else None
                e.close()  # the error response holds the connection open until closed
                if e.code not in self.RETRY_HTTP:
                    raise FeedError(f"{url}: HTTP {e.code}") from e
                if attempt < self.retries - 1:
                    self.sleep(backoff_delay(attempt, retry_after=retry_after))
            except (urllib.error.URLError, OSError) as e:  # DNS, refused, reset, connect timeout
                last = e
                if attempt < self.retries - 1:
                    self.sleep(backoff_delay(attempt))
        raise FeedError(f"{url}: {last} ({self.retries} attempts)")

    def _read_retrying(self, url: str, consume, headers: Optional[dict] = None):
        """open() retries connecting; a timeout or reset while reading the body is retried here."""
        t0 = self.clock()
        for attempt in range(self.retries):
            try:
                with self.open(url, headers) as r:
                    return consume(r)
            except OSError as e:  # TimeoutError, ConnectionResetError, ... while reading
                if attempt == self.retries - 1 or self._out_of_time(t0):
                    raise FeedError(f"{url}: {type(e).__name__} while reading ({self.retries} attempts)") from e
                self.sleep(backoff_delay(attempt))

    def get_bytes(self, url: str, headers: Optional[dict] = None, accept_gzip: bool = False,
                  limit: Optional[int] = None) -> bytes:
        """The body of ``url``.  ``accept_gzip`` asks for gzip transfer encoding (decoded, bounded).

        ``limit``: read at most ``limit + 1`` bytes of (decoded) body, so a caller can refuse an oversize answer
        without holding all of it.
        """
        if accept_gzip:
            cap = MAX_DECOMPRESSED if limit is None else min(limit, MAX_DECOMPRESSED)

            def consume(r):
                gz = getattr(r, "headers", None) is not None and \
                    (r.headers.get("Content-Encoding") or "").lower() == "gzip"
                src = gzip.GzipFile(fileobj=r) if gz else r
                body = src.read(cap + 1)  # a hostile mirror cannot gzip-bomb us
                if len(body) > cap and limit is None:
                    raise FeedError(f"{url}: decompressed size exceeds {MAX_DECOMPRESSED >> 20} MiB")
                return body
            return self._read_retrying(url, consume, {**(headers or {}), "Accept-Encoding": "gzip"})
        data = self._read_retrying(url, (lambda r: r.read()) if limit is None else (lambda r: r.read(limit + 1)),
                                   headers)
        if url.endswith(".gz") and data[:2] == b"\x1f\x8b":
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as g:  # bounded: a hostile mirror cannot gzip-bomb us
                data = g.read(MAX_DECOMPRESSED + 1)
            if len(data) > MAX_DECOMPRESSED:
                raise FeedError(f"{url}: decompressed size exceeds {MAX_DECOMPRESSED >> 20} MiB")
        return data

    def download(self, url: str, dest: str, headers: Optional[dict] = None, accept_gzip: bool = False,
                 info: Optional[dict] = None) -> str:
        """Fetch ``url`` into ``dest`` atomically.  ``info`` (optional) receives the response's ``etag``.

        ``accept_gzip`` asks for gzip transfer encoding and decodes it while writing (bounded, like get_bytes).
        Raises NotModified when ``headers`` carry If-None-Match and the server says 304.
        """
        fd, tmp = tempfile.mkstemp(prefix=os.path.basename(dest) + ".", suffix=".part", dir=os.path.dirname(dest) or ".")
        os.close(fd)
        hdrs = dict(headers or {})
        if accept_gzip:
            hdrs["Accept-Encoding"] = "gzip"
        info = info if info is not None else {}

        def consume(r):
            info["etag"] = r.headers.get("ETag", "") if getattr(r, "headers", None) else ""
            gz = accept_gzip and getattr(r, "headers", None) is not None and \
                (r.headers.get("Content-Encoding") or "").lower() == "gzip"
            src = gzip.GzipFile(fileobj=r) if gz else r
            n = 0
            with open(tmp, "wb") as f:  # rewritten from the start on every attempt
                while True:
                    chunk = src.read(1 << 20)
                    if not chunk:
                        break
                    n += len(chunk)
                    if gz and n > MAX_DECOMPRESSED:  # a hostile mirror cannot gzip-bomb us
                        raise FeedError(f"{url}: decompressed size exceeds {MAX_DECOMPRESSED >> 20} MiB")
                    f.write(chunk)
        try:
            self._read_retrying(url, consume, hdrs)
            os.replace(tmp, dest)  # atomic: readers see the old or the new file, never a partial one
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        return dest


class Source:
    """Base class for an advisory source plugin.

    Subclasses implement :meth:`sync`.  ``name`` must be unique; per-source
    configuration comes from ``[feeds.<name>]``.
    """

    name = "base"
    default_enabled = False

    def __init__(self, db: Database, cfg: dict, fetcher: Fetcher, workdir: str):
        self.db = db
        self.cfg = cfg or {}
        self.fetcher = fetcher
        self.workdir = workdir
        self.store = Store(db)

    def sync(self, full: bool = False, log=print) -> dict:  # pragma: no cover - interface
        raise NotImplementedError

    # feed_state helpers
    def state(self, key: Optional[str] = None) -> dict:
        r = self.db.one("SELECT * FROM feed_state WHERE source=?", (key or self.name,))
        return dict(r) if r else {}

    def save_state(self, key: Optional[str] = None, **kw) -> None:
        key = key or self.name
        with self.db.tx() as c:
            c.execute("INSERT OR IGNORE INTO feed_state(source) VALUES(?)", (key,))
            for k, v in kw.items():
                if k == "stats":
                    v = dumps(v)
                c.execute(f"UPDATE feed_state SET {k}=? WHERE source=?", (v, key))


# --------------------------------------------------------------------------- normalized store

DISTRO_PREFIXES = ("Debian", "Ubuntu", "Alpine", "Rocky Linux", "AlmaLinux", "Red Hat", "SUSE", "openSUSE",
                   "Mageia", "openEuler", "Azure Linux", "Wolfi", "Chainguard", "MinimOS", "Alpaquita",
                   "BellSoft Hardened Containers", "Echo", "CleanStart", "TuxCare")


def scheme_for_ecosystem(eco: str) -> str:
    base = eco.split(":", 1)[0]
    if base in ("Debian", "Ubuntu"):
        return "dpkg"
    if base in ("Alpine", "Wolfi", "Chainguard", "Alpaquita", "MinimOS"):
        return "apk"
    if base in ("Rocky Linux", "AlmaLinux", "Red Hat", "SUSE", "openSUSE", "Mageia", "openEuler", "Azure Linux"):
        return "rpm"
    if base == "PyPI":
        return "pep440"
    if base in ("npm", "Go", "crates.io", "Packagist", "RubyGems", "NuGet", "Hex", "Pub"):
        return "semver"
    return "generic"


def is_distro_ecosystem(eco: str) -> bool:
    return eco.split(":", 1)[0] in DISTRO_PREFIXES


def _older(new: Optional[str], stored: Optional[str]) -> bool:
    """True when ``new`` is an earlier modification time than ``stored`` (ISO 8601, compared to the second)."""
    if not new or not stored:
        return False
    return new.replace(" ", "T")[:19] < stored.replace(" ", "T")[:19]


def shrinks(new: int, old: Optional[int], limit: float = 0.5, minimum: int = 100) -> bool:
    """Plausibility: would ``new`` records replace ``old`` with less than ``limit`` of them?  Real advisory data
    grows; a sudden drop is a truncated download or a broken or tampered mirror."""
    return bool(old) and old >= minimum and new < old * limit


class Store:
    """Writes normalized advisory data; merges per-CVE across sources."""

    SOURCE_RANK = {"nvd": 3, "osv": 2, "local": 2, "kev": 1}

    def __init__(self, db: Database):
        self.db = db
        self.stale = 0  # records older than the stored version of the same advisory: skipped (no rollback)

    def advisory_digest(self, payload: Any) -> str:
        return hashlib.sha256(dumps(payload).encode()).hexdigest()[:32]

    def put_advisory(self, adv_id: str, source: str, modified: Optional[str], vuln_ids: Iterable[str],
                     affected_rows: list[dict], vuln_fields: dict, withdrawn: Optional[str] = None,
                     digest_payload: Any = None, keep: Optional[Any] = None) -> bool:
        """``keep(row) -> bool`` filters which distro rows are stored in full; every distro
        row is still recorded in ``distro_presence``."""
        """Store one advisory; returns True when anything changed."""
        vuln_ids = sorted(set(vuln_ids))
        digest = self.advisory_digest(digest_payload if digest_payload is not None
                                      else [vuln_ids, affected_rows, vuln_fields, withdrawn])
        with self.db.tx() as c:
            old = c.execute("SELECT digest, modified FROM advisories WHERE id=?", (adv_id,)).fetchone()
            if old and old["digest"] == digest:
                return False
            if old and source != "local" and _older(modified, old["modified"]):
                # a replayed or stale copy (old mirror, old export) must not roll back a newer statement
                self.stale += 1
                return False
            c.execute("INSERT INTO advisories(id, source, modified, withdrawn, digest) VALUES(?,?,?,?,?)"
                      " ON CONFLICT(id) DO UPDATE SET modified=excluded.modified, withdrawn=excluded.withdrawn,"
                      " digest=excluded.digest", (adv_id, source, modified, withdrawn, digest))
            prev_vulns = [r[0] for r in c.execute("SELECT vuln_id FROM advisory_vulns WHERE advisory_id=?", (adv_id,))]
            c.execute("DELETE FROM affected WHERE advisory_id=?", (adv_id,))
            c.execute("DELETE FROM advisory_vulns WHERE advisory_id=?", (adv_id,))
            c.execute("DELETE FROM distro_presence WHERE advisory_id=?", (adv_id,))
            if not withdrawn:
                for v in vuln_ids:
                    c.execute("INSERT OR IGNORE INTO advisory_vulns(advisory_id, vuln_id) VALUES(?,?)", (adv_id, v))
                for r in affected_rows:
                    if r["kind"] == "distro":
                        c.execute("INSERT OR IGNORE INTO distro_presence(advisory_id, ecosystem, package) VALUES (?,?,?)",
                                  (adv_id, r["ecosystem"], r["package"]))
                        if keep is not None and not keep(r):
                            continue
                    c.execute("INSERT INTO affected(advisory_id, kind, ecosystem, package, scheme, ranges, versions,"
                              " status, meta) VALUES (?,?,?,?,?,?,?,?,?)",
                              (adv_id, r["kind"], r["ecosystem"], r["package"], r["scheme"], dumps(r.get("ranges", [])),
                               dumps(r.get("versions", [])), r.get("status"), dumps(r.get("meta", {}))))
                    self._eco_stat(c, r["ecosystem"], source, modified)
            seq = self.db.next_seq()
            for v in sorted(set(vuln_ids) | set(prev_vulns)):
                self.merge_vuln(c, v, source, adv_id, vuln_fields if v in vuln_ids else {}, modified, seq)
        return True

    def _eco_stat(self, c, eco: str, source: str, modified: Optional[str]) -> None:
        c.execute("INSERT INTO ecosystem_stats(ecosystem, source, records, last_modified) VALUES(?,?,1,?)"
                  " ON CONFLICT(ecosystem) DO UPDATE SET records=records+1,"
                  " last_modified=MAX(COALESCE(last_modified,''), COALESCE(excluded.last_modified,''))",
                  (eco, source, modified))

    def merge_vuln(self, c, vid: str, source: str, adv_id: str, f: dict, modified: Optional[str], seq: int) -> None:
        row = c.execute("SELECT * FROM vulns WHERE id=?", (vid,)).fetchone()
        ts = now()
        if row is None:
            c.execute("INSERT INTO vulns(id, first_seen, seq) VALUES(?,?,?)", (vid, ts, seq))
            row = c.execute("SELECT * FROM vulns WHERE id=?", (vid,)).fetchone()
        sources = loads(row["sources"], {})
        s = sources.setdefault(source, {"advisories": []})
        if adv_id not in s["advisories"]:
            s["advisories"].append(adv_id)
            s["advisories"] = sorted(s["advisories"])[-50:]
        if modified:
            s["modified"] = max(s.get("modified") or "", modified)
        upd: dict[str, Any] = {"sources": dumps(sources), "seq": seq}
        rank = self.SOURCE_RANK.get(source, 1)
        cur_rank = loads(row["distro_priority"], {}).get("_summary_rank", 0)
        if f.get("summary") and (not row["summary"] or rank >= cur_rank):
            upd["summary"] = f["summary"][:4000]
        if f.get("published"):
            upd["published"] = min(x for x in (row["published"], f["published"]) if x)
        if modified:
            upd["modified"] = max(row["modified"] or "", modified)
        score = f.get("cvss_score")
        vector = f.get("cvss_vector")
        if score is None and vector and vector.startswith("CVSS:3"):
            score = cvss3_base(vector)
        if score is not None and (row["cvss_score"] is None or source == "nvd" or rank >= 3):
            upd.update(cvss_score=score, cvss_vector=vector, cvss_version=f.get("cvss_version"),
                       severity=severity_from_score(score))
        elif row["severity"] in (None, "unknown") and f.get("severity"):
            upd["severity"] = f["severity"]
        if f.get("refs"):
            refs = loads(row["refs"], [])
            for r in f["refs"]:
                if r not in refs:
                    refs.append(r)
            upd["refs"] = dumps(refs[:60])
        dp = loads(row["distro_priority"], {})
        if f.get("distro_priority"):
            dp.update(f["distro_priority"])
        if f.get("summary") and rank >= cur_rank:
            dp["_summary_rank"] = rank
        upd["distro_priority"] = dumps(dp)
        if "severity" not in upd and row["cvss_score"] is None and row["severity"] in (None, "unknown"):
            # derive from distro priority when no CVSS anywhere
            prio = {k: v for k, v in dp.items() if not k.startswith("_")}
            best = max((self._prio_sev(v) for v in prio.values()), key=sev_rank, default="unknown")
            upd["severity"] = best
        sets = ", ".join(f"{k}=?" for k in upd)
        c.execute(f"UPDATE vulns SET {sets} WHERE id=?", (*upd.values(), vid))

    @staticmethod
    def _prio_sev(p: str) -> str:
        p = (p or "").lower()
        if p in ("critical",):
            return "critical"
        if p in ("high", "important"):
            return "high"
        if p in ("medium", "moderate"):
            return "medium"
        if p in ("low", "negligible", "unimportant"):
            return "low"
        return "unknown"

    def set_kev(self, entries: dict[str, dict]) -> int:
        """entries: CVE -> {dateAdded, knownRansomwareCampaignUse}.  Returns number changed."""
        changed = 0
        with self.db.tx() as c:
            current = {r["id"] for r in c.execute("SELECT id FROM vulns WHERE kev=1")}
            for cve, e in entries.items():
                if cve in current:
                    continue
                seq = self.db.next_seq()
                if c.execute("SELECT 1 FROM vulns WHERE id=?", (cve,)).fetchone() is None:
                    c.execute("INSERT INTO vulns(id, first_seen, seq, severity) VALUES(?,?,?,?)", (cve, now(), seq, "unknown"))
                c.execute("UPDATE vulns SET kev=1, kev_added=?, kev_ransomware=?, seq=? WHERE id=?",
                          (e.get("dateAdded"), e.get("knownRansomwareCampaignUse"), seq, cve))
                changed += 1
            for cve in current - set(entries):
                seq = self.db.next_seq()
                c.execute("UPDATE vulns SET kev=0, seq=? WHERE id=?", (seq, cve))
                changed += 1
        return changed
