"""Ubuntu VEX: the Ubuntu Security Team's per-release status of every CVE, including why there is no fix.

OSV's Ubuntu records say which versions are affected and where a fix is, but an unfixed package looks the same
whether the team still has to fix it, decided not to, deferred it, or has not looked yet.  Canonical publishes
the team's per-release statements as OpenVEX documents, one per CVE, in a single archive::

    https://security-metadata.canonical.com/vex/vex-all.tar.xz   (about 85 MB; 33 GB unpacked, read as a stream)

Each statement names the release in the product's purl (``pkg:deb/ubuntu/<pkg>@<ver>?arch=source&distro=noble``)
and the team's decision in its status and texts.  This source keeps the decisions as distribution notes
(``distro_notes``), like the Debian tracker; the matching still comes from OSV, and correlation uses the notes to
explain and grade a verdict (see ``Correlator._apply_distro_note``):

    affected, "decided to not fix it"           -> ignored        (the tracker's 'ignored')
    affected, "no longer supported"             -> end-of-life
    affected, "being actively worked on"        -> pending
    under_investigation, "currently deferred"   -> postponed      (the tracker's 'deferred')
    under_investigation, otherwise              -> undetermined   (the tracker's 'needs-triage')
    not_affected, "not affected by the issue"   -> not-affected, with the team's reason

"needs fixing", "fixed" and "does not exist in the archive" add nothing to OSV and are not stored.

The archive carries no signature (checked 2026-12-06: no .asc, .sig, .gpg or checksum file is published next
to it).  It is fetched over TLS, again only when its ETag changed, and a file that would drop more than half of
the stored notes is refused.  For an air-gapped segment point ``url`` at a mirror
(``file:///srv/mirror/ubuntu-vex-all.tar.xz``).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tarfile
from typing import Iterable, Iterator, Optional
from urllib.parse import unquote

from ..db import now
from .base import FeedError, NotModified
from .debian_tracker import DebianTrackerSource

DEFAULT_URL = "https://security-metadata.canonical.com/vex/vex-all.tar.xz"
FAMILY = "Ubuntu"
MAX_DOC_MB = 64              # the largest document seen is 16 MB (a kernel CVE listing every kernel flavour)
MAX_DOCS = 500_000           # about 79,000 CVE documents in 2026
# archive pockets whose statements describe the Ubuntu Pro packages of a release
PRO_POCKETS = ("esm-apps", "esm-infra", "esm-infra-legacy", "esm-apps-legacy", "esm")
MAX_REASON = 300
RANK = {"ignored": 6, "end-of-life": 5, "postponed": 5, "pending": 4, "undetermined": 3, "not-affected": 1}

_PREFIX = "pkg:deb/ubuntu/"
_PACKAGE = re.compile(r"^[a-z0-9][a-z0-9+.~-]{0,99}$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_MEMBER = re.compile(r"^(?:\./)?vex/cve/\d{4}/CVE-\d{4}-\d{4,7}\.json$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_NOTES = re.compile(r"CVE Notes / justification:\s*(.*)$", re.S)


def _codenames() -> dict:
    from ..inventory import _load
    return dict((_load("distros.json").get("ubuntu") or {}).get("codenames") or {})


def _reason(*texts: Optional[str]) -> str:
    """The team's own words after 'CVE Notes / justification:', if any."""
    for t in texts:
        m = _NOTES.search(t or "")
        if m and m.group(1).strip():
            return _CONTROL.sub(" ", m.group(1)).strip()[:MAX_REASON]
    return ""


def ecosystem(distro: str, codenames: dict) -> Optional[str]:
    """purl 'distro' -> the OSV ecosystem it describes: 'noble' -> 'Ubuntu:24.04:LTS',
    'esm-apps/noble' -> 'Ubuntu:Pro:24.04:LTS', 'oracular' -> 'Ubuntu:24.10'; FIPS, realtime and other
    special pockets, and codenames we do not know -> None."""
    parts = distro.split("/")
    if len(parts) == 1:
        pocket, code = "", parts[0]
    elif len(parts) == 2 and parts[0] in PRO_POCKETS:
        pocket, code = "pro", parts[1]
    elif len(parts) == 2 and parts[1] == "esm":  # 'trusty/esm'
        pocket, code = "pro", parts[0]
    else:
        return None
    ver = codenames.get(code)
    if not ver:
        return None
    lts = ver.endswith(".04") and int(ver.split(".")[0]) % 2 == 0
    if pocket:
        return f"{FAMILY}:Pro:{ver}:LTS" if lts else None
    return f"{FAMILY}:{ver}:LTS" if lts else f"{FAMILY}:{ver}"


def classify(stmt: dict) -> Optional[tuple[str, str]]:
    """One OpenVEX statement -> (note status, reason), or None when it adds nothing to OSV."""
    status = stmt.get("status")
    action = str(stmt.get("action_statement") or "")
    impact = str(stmt.get("impact_statement") or "")
    notes = str(stmt.get("status_notes") or "")
    if status == "affected":
        if "decided to not fix" in action:
            return "ignored", _reason(action)
        if "no longer supported" in action:
            return "end-of-life", ""
        if "actively worked on" in action:
            return "pending", _reason(action)
        return None  # needs fixing: OSV already says so
    if status == "under_investigation":
        if "deferred" in notes:
            return "postponed", _reason(notes)
        return "undetermined", _reason(notes)
    if status == "not_affected":
        if "does not exist in the archive" in impact or impact.startswith("This binary package"):
            return None
        return "not-affected", _reason(impact) or str(stmt.get("justification") or "").replace("_", " ")[:MAX_REASON]
    return None  # fixed


class Scope:
    """What the fleet needs: its Ubuntu releases (OSV ecosystem names) and the package names installed there.
    The archive has notes for about 4.5 million (release, package, CVE) triples; a fleet needs a few thousand."""

    def __init__(self, ecosystems: Iterable[str], packages: Iterable[str]):
        self.ecosystems = frozenset(ecosystems)
        self.packages = frozenset(packages)

    def __contains__(self, key: tuple) -> bool:  # (ecosystem, package, vuln_id)
        return key[0] in self.ecosystems and key[1] in self.packages

    def digest(self) -> str:
        h = hashlib.sha256()
        for part in (sorted(self.ecosystems), sorted(self.packages)):
            h.update("\n".join(part).encode() + b"\0")
        return h.hexdigest()


def doc_rows(doc: dict, codenames: dict, scope: Optional[Scope] = None) -> Iterator[tuple]:
    """An OpenVEX document -> (ecosystem, package, vuln_id, status, reason, urgency) rows.

    Source packages are used when a statement lists them; otherwise its binary packages.  When one release and
    package has several statements, the most actionable one is kept.  With ``scope``, only its releases and
    packages (a kernel CVE lists every kernel flavour of every release: the cheap name test comes first).
    """
    best: dict = {}
    eco_of: dict = {}
    for s in doc.get("statements") or []:
        if not isinstance(s, dict):
            continue
        vuln = s.get("vulnerability") if isinstance(s.get("vulnerability"), dict) else {}
        cve = vuln.get("name")
        if not isinstance(cve, str) or not _CVE.match(cve):
            continue
        c = classify(s)
        if c is None:
            continue
        srcs: set = set()
        bins: set = set()
        for p in s.get("products") or []:
            pid = p.get("@id") if isinstance(p, dict) else None
            if not isinstance(pid, str) or not pid.startswith(_PREFIX):
                continue
            at = pid.find("@", len(_PREFIX))
            q = pid.find("?", at)
            if at < 0 or q < 0:
                continue
            name = unquote(pid[len(_PREFIX):at])
            if scope is not None and name not in scope.packages:
                continue
            query = dict(x.split("=", 1) for x in pid[q + 1:].split("&") if "=" in x)
            distro = unquote(query.get("distro", ""))
            if distro not in eco_of:
                eco_of[distro] = ecosystem(distro, codenames)
            eco = eco_of[distro]
            if not eco or (scope is not None and eco not in scope.ecosystems) or not _PACKAGE.match(name):
                continue
            (srcs if query.get("arch") == "source" else bins).add((eco, name))
        if scope is not None and not srcs and bins and any(
                isinstance(p, dict) and "arch=source" in str(p.get("@id", "")) for p in s.get("products") or []):
            bins = set()  # the statement names source packages, none of them installed: its binaries follow them
        for eco, name in (srcs or bins):
            k = (eco, name, cve)
            if k not in best or RANK[c[0]] > RANK[best[k][0]]:
                best[k] = c
    for (eco, name, cve), (st, reason) in sorted(best.items()):
        yield eco, name, cve, st, reason, ""


def parse_archive(fileobj=None, path: Optional[str] = None, codenames: Optional[dict] = None, log=print,
                  max_doc: int = MAX_DOC_MB << 20, stats: Optional[dict] = None,
                  scope: Optional[Scope] = None) -> Iterator[tuple]:
    """The (xz-compressed) archive, read as a stream -> note rows.  Unreadable or oversize documents are counted
    in ``stats`` and skipped: a statement that cannot be read leaves OSV's verdict as it is."""
    codenames = codenames if codenames is not None else _codenames()
    stats = stats if stats is not None else {}
    stats.update(documents=0, errors=0, oversize=0)
    with (tarfile.open(fileobj=fileobj, mode="r|*") if fileobj is not None else tarfile.open(path, mode="r|*")) as tf:
        for m in tf:
            if not m.isfile() or not _MEMBER.match(m.name):
                continue
            stats["documents"] += 1
            if stats["documents"] > MAX_DOCS:
                raise FeedError(f"ubuntu-vex: more than {MAX_DOCS} documents; refusing the archive")
            if m.size > max_doc:
                stats["oversize"] += 1
                log(f"ubuntu-vex: {m.name}: {m.size >> 20} MB exceeds max_document_mb; skipped")
                continue
            f = tf.extractfile(m)
            if f is None:
                continue
            try:
                doc = json.loads(f.read())
                if not isinstance(doc, dict):
                    raise ValueError("not an OpenVEX document")
                yield from doc_rows(doc, codenames, scope)
            except (ValueError, KeyError, TypeError, AttributeError) as e:
                stats["errors"] += 1
                if stats["errors"] <= 5:
                    log(f"ubuntu-vex: {m.name}: {e}; skipped")
            if stats["documents"] % 10000 == 0:
                log(f"ubuntu-vex: {stats['documents']} documents")
    if not stats["documents"]:
        raise FeedError("ubuntu-vex: no VEX documents found in the archive (expected vex/cve/<year>/CVE-*.json)")


class UbuntuVEXSource(DebianTrackerSource):
    """Stored like the Debian tracker's notes (``import_rows``: replace, mark changed vulnerabilities, refuse a
    file that would drop more than half of them)."""
    name = "ubuntu-vex"
    default_enabled = True

    @property
    def url(self) -> str:
        return self.cfg.get("url", DEFAULT_URL)

    @property
    def max_doc(self) -> int:
        try:
            return max(1, int(self.cfg.get("max_document_mb", MAX_DOC_MB))) << 20
        except (TypeError, ValueError):
            return MAX_DOC_MB << 20

    def scope(self) -> Scope:
        """The fleet's Ubuntu releases and the package names (binary and source) installed on them."""
        ecos: set = set()
        hosts: list = []
        for r in self.db.q("SELECT id, distro_ecosystems FROM hosts"):
            pats = (json.loads(r["distro_ecosystems"] or "{}") or {}).get("patterns", [])
            mine = [p for p in pats if p.split(":", 1)[0] == FAMILY and not any(ch in p for ch in "*?[")]
            if mine:
                ecos.update(mine)
                hosts.append(r["id"])
        names: set = set()
        for i in range(0, len(hosts), 500):
            chunk = hosts[i:i + 500]
            for r in self.db.q("SELECT DISTINCT name, source_name FROM components WHERE pkg_type='deb' AND host_id IN "
                               f"({','.join('?' * len(chunk))})", chunk):
                names.update(n for n in (r["name"], r["source_name"]) if n)
        return Scope(ecos, names)

    def sync(self, full: bool = False, log=print) -> dict:
        scope = self.scope()
        if not scope.ecosystems and not self.cfg.get("always"):
            log("ubuntu-vex: no Ubuntu hosts in the inventory; nothing to do")
            return {"skipped": "no Ubuntu hosts"}
        self.save_state(last_run=now(), status="running")
        try:
            return self._sync(full, log, scope)
        except Exception as e:  # recorded for `feeds status`; the cycle degrades and the circuit breaker backs off
            self.save_state(status="error", error=str(e)[:500])
            raise

    def _sync(self, full: bool, log, scope: Scope) -> dict:
        prev = json.loads(self.state().get("stats") or "{}") or {}
        dest = os.path.join(self.workdir, "ubuntu-vex-all.tar.xz")
        same_scope = prev.get("scope") == scope.digest()  # a new release or package: read the archive again
        headers = {"If-None-Match": prev["etag"]} if prev.get("etag") and same_scope and not full else {}
        info: dict = {}
        try:
            self.fetcher.download(self.url, dest, headers=headers, info=info)
        except NotModified:
            log("ubuntu-vex: unchanged since the last sync")
            self.save_state(last_success=now(), status="ok", error=None)
            return {"mode": "unchanged", "rows": prev.get("rows")}
        try:
            res = self.import_file(dest, log, force=full, scope=scope)
        finally:
            try:
                os.remove(dest)
            except OSError:
                pass
        res["etag"] = info.get("etag") or ""
        problems = res.get("errors", 0) + res.get("oversize", 0)
        self.save_state(last_success=now(), status="partial" if problems else "ok",
                        error=(f"{res.get('errors', 0)} unreadable, {res.get('oversize', 0)} oversize document(s) "
                               "skipped") if problems else None, stats=res)
        return res

    def import_file(self, path: str, log=print, force: bool = False, scope: Optional[Scope] = None) -> dict:
        """Import an archive (a downloaded or mirrored vex-all.tar.xz) for ``scope`` (default: the fleet now)."""
        scope = scope if scope is not None else self.scope()
        stats: dict = {}
        res = self.import_rows(parse_archive(path=path, log=log, max_doc=self.max_doc, stats=stats, scope=scope),
                               log, force=force, in_scope=scope.__contains__)
        res.update(stats, scope=scope.digest(), releases=sorted(scope.ecosystems))
        return res
