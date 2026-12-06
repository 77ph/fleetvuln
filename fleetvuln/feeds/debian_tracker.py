"""Debian security tracker: the security team's per-release triage notes.

OSV's Debian records say which versions are affected and where a fix is, but they lose *why* a release has no
fix.  The tracker's ``data/CVE/list`` keeps it::

    CVE-2099-0001 (Integer overflow in ...)
            - libexample 1.3-2 (bug #1000001)
            [bookworm] - libexample <ignored> (affected code not built)
            [bullseye] - libexample <no-dsa> (Minor issue)
            NOTE: ...
    CVE-2099-0002 (...)
            - libother <undetermined>

(Lines inside a block start with a tab.)

This source stores those notes (``distro_notes``): ``no-dsa``, ``ignored``, ``postponed``, ``not-affected``,
``end-of-life``, ``undetermined`` and the ``unimportant`` urgency, each with the tracker's reason.  The matching
still comes from OSV; correlation uses the notes to explain and grade a verdict (see ``Correlator._apply_distro_note``).
A line without ``[release]`` is the tracker's statement for unstable, which it applies to every release that has no
line of its own: those are stored for the family (``Debian``).

The file is about 70 MB (13 MB with gzip transfer encoding); an unchanged file is not downloaded again (ETag).
For an air-gapped segment point ``url`` at a mirror (``file:///srv/mirror/debian-cve-list``).
"""
from __future__ import annotations

import json
import os
import re
from typing import Iterable, Iterator, Optional

from ..db import now
from .base import FeedError, NotModified, Source

DEFAULT_URL = "https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/CVE/list"
FAMILY = "Debian"
NOTE_STATUSES = ("no-dsa", "ignored", "postponed", "not-affected", "end-of-life", "undetermined")
FAMILY_STATUSES = ("not-affected", "undetermined")  # an unstable-line status the tracker applies to all releases
URGENCIES = ("unimportant", "low", "medium", "high")
MAX_LINE = 4096
MAX_ROWS = 2_000_000
MAX_REASON = 300
# plausibility: a file that would drop more than this share of the stored notes is refused (truncated download,
# a broken or tampered mirror); `feeds sync --full debian-tracker` accepts it deliberately
SHRINK_LIMIT = 0.5
SHRINK_MIN_ROWS = 1000

_HEADER = re.compile(r"^(CVE-\d{4}-\d{4,7})(?:\s|$)")
_ANNOTATION = re.compile(r"^\s+(?:\[([a-z][a-z-]{1,20})\]\s+)?-\s+([a-z0-9][a-z0-9+.-]{0,99})(?:\s+(.*))?$")
_STATUS = re.compile(r"^<([a-z-]{2,20})>\s*(?:\((.*)\))?\s*$")
_VERSION = re.compile(r"^([A-Za-z0-9.+~:-]{1,100})\s*(?:\((.*)\))?\s*$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _codenames() -> dict:
    from ..inventory import _load
    return dict((_load("distros.json").get("debian") or {}).get("codenames") or {})


def _clean(text: Optional[str]) -> str:
    return _CONTROL.sub(" ", text or "").strip()[:MAX_REASON]


def _urgency(paren: Optional[str]) -> str:
    """'bug #1054290; unimportant' -> 'unimportant'."""
    for part in (paren or "").split(";"):
        p = part.strip().rstrip("*").lower()
        if p in URGENCIES:
            return p
    return ""


def parse_annotation(line: str) -> Optional[dict]:
    """One package line of a CVE block -> {release, package, status, reason, urgency}, or None."""
    m = _ANNOTATION.match(line)
    if not m:
        return None
    release, package, rest = m.group(1) or "", m.group(2), (m.group(3) or "").strip()
    s = _STATUS.match(rest)
    if s:
        status, paren = s.group(1), s.group(2)
        reason = "" if status == "unfixed" else _clean(paren)
        return {"release": release, "package": package, "status": status, "reason": reason,
                "urgency": _urgency(paren) if status == "unfixed" else ""}
    v = _VERSION.match(rest) if rest else None
    if rest and not v:
        return None
    return {"release": release, "package": package, "status": "fixed" if rest else "unfixed", "reason": "",
            "urgency": _urgency(v.group(2) if v else None)}


def parse(lines: Iterable[str], codenames: Optional[dict] = None) -> Iterator[tuple]:
    """``data/CVE/list`` -> (ecosystem, package, vuln_id, status, reason, urgency) rows worth keeping.

    Kept: release lines with a triage status (or the unimportant urgency); unstable lines whose status or
    urgency the tracker applies to every release; and, for a CVE that has such a family-wide statement, every
    release line of the same package, so a release's own statement overrides the family one.
    """
    codenames = codenames if codenames is not None else _codenames()
    cve = None
    block: list = []

    def flush():
        family = {a["package"]: a for a in block if not a["release"]}
        for a in block:
            if a["release"]:
                ver = codenames.get(a["release"])
                if not ver:
                    continue  # sid, experimental, or a codename we do not know
                fam = family.get(a["package"])
                inherits = fam is not None and (fam["status"] in FAMILY_STATUSES or fam["urgency"] == "unimportant")
                if a["status"] in NOTE_STATUSES or a["urgency"] == "unimportant" or inherits:
                    yield (f"{FAMILY}:{ver}", a["package"], cve, a["status"], a["reason"], a["urgency"])
            elif a["status"] in FAMILY_STATUSES or a["urgency"] == "unimportant":
                yield (FAMILY, a["package"], cve, a["status"], a["reason"], a["urgency"])

    for line in lines:
        if len(line) > MAX_LINE:
            continue
        line = line.rstrip("\n")
        if not line:
            continue
        if not line[0].isspace():
            if cve:
                yield from flush()
            m = _HEADER.match(line)
            cve, block = (m.group(1) if m else None), []
            continue
        if cve:
            a = parse_annotation(line)
            if a:
                block.append(a)
    if cve:
        yield from flush()


class DebianTrackerSource(Source):
    name = "debian-tracker"
    default_enabled = True

    @property
    def url(self) -> str:
        return self.cfg.get("url", DEFAULT_URL)

    def fleet_has_debian(self) -> bool:
        for r in self.db.q("SELECT distro_ecosystems FROM hosts"):
            pats = (json.loads(r["distro_ecosystems"] or "{}") or {}).get("patterns", [])
            if any(p.split(":", 1)[0] == FAMILY for p in pats):
                return True
        return False

    def sync(self, full: bool = False, log=print) -> dict:
        if not self.fleet_has_debian() and not self.cfg.get("always"):
            log("debian-tracker: no Debian-family hosts in the inventory; nothing to do")
            return {"skipped": "no Debian-family hosts"}
        self.save_state(last_run=now(), status="running")
        try:
            return self._sync(full, log)
        except Exception as e:  # recorded for `feeds status`; the cycle degrades and the circuit breaker backs off
            self.save_state(status="error", error=str(e)[:500])
            raise

    def _sync(self, full: bool, log) -> dict:
        prev = json.loads(self.state().get("stats") or "{}") or {}
        dest = os.path.join(self.workdir, "debian-cve-list")
        headers = {} if full or not prev.get("etag") else {"If-None-Match": prev["etag"]}
        info: dict = {}
        try:
            self.fetcher.download(self.url, dest, headers=headers, accept_gzip=True, info=info)
        except NotModified:
            log("debian-tracker: unchanged since the last sync")
            self.save_state(last_success=now(), status="ok", error=None)
            return {"mode": "unchanged", "rows": prev.get("rows")}
        try:
            with open(dest, encoding="utf-8", errors="replace") as f:
                res = self.import_rows(parse(f), log, force=full)
        finally:
            try:
                os.remove(dest)
            except OSError:
                pass
        res["etag"] = info.get("etag") or ""
        self.save_state(last_success=now(), status="ok", error=None, stats=res)
        return res

    def import_rows(self, rows: Iterable[tuple], log=print, force: bool = False, in_scope=None) -> dict:
        """Replace this source's notes; mark vulnerabilities whose notes changed so the next cycle re-evaluates them.

        Refuses (unless ``force``) a file that would drop more than half of the stored notes: the tracker only
        grows, so that is a truncated download or a broken or tampered mirror, not a real change.  ``in_scope``
        (optional, (ecosystem, package, vuln_id) -> bool) limits that count to notes the import still covers.
        """
        new: dict = {}
        for r in rows:
            if len(new) >= MAX_ROWS:
                raise FeedError(f"{self.name}: more than {MAX_ROWS} notes; refusing the file")
            new[(r[0], r[1], r[2])] = r[3:]
        with self.db.tx() as c:
            old = {(r["ecosystem"], r["package"], r["vuln_id"]): (r["status"], r["reason"], r["urgency"])
                   for r in c.execute("SELECT * FROM distro_notes WHERE source=?", (self.name,))}
            kept = len(old) if in_scope is None else sum(1 for k in old if in_scope(k))
            if not force and kept >= SHRINK_MIN_ROWS and len(new) < kept * SHRINK_LIMIT:
                raise FeedError(f"{self.name}: the file has {len(new)} notes, the stored data {kept}; refusing "
                                f"to drop more than {int((1 - SHRINK_LIMIT) * 100)}% (truncated or tampered file?). "
                                f"If the change is real: fleetvuln feeds sync --full {self.name}")
            changed = {k for k in new.keys() | old.keys() if new.get(k) != old.get(k)}
            for k in changed:
                if k in new:
                    c.execute("INSERT INTO distro_notes(source, ecosystem, package, vuln_id, status, reason, urgency)"
                              " VALUES (?,?,?,?,?,?,?) ON CONFLICT(ecosystem, package, vuln_id) DO UPDATE SET"
                              " source=excluded.source, status=excluded.status, reason=excluded.reason,"
                              " urgency=excluded.urgency", (self.name, *k, *new[k]))
                else:
                    c.execute("DELETE FROM distro_notes WHERE ecosystem=? AND package=? AND vuln_id=?", k)
            vids = sorted({k[2] for k in changed})
            if vids:
                seq = self.db.next_seq()
                for i in range(0, len(vids), 500):
                    chunk = vids[i:i + 500]
                    c.execute(f"UPDATE vulns SET seq=? WHERE id IN ({','.join('?' * len(chunk))})", (seq, *chunk))
        log(f"{self.name}: {len(new)} notes, {len(changed)} changed ({len(vids)} vulnerabilities)")
        return {"mode": "full", "rows": len(new), "changed": len(changed), "vulns": len(vids)}

