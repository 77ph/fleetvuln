"""Red Hat CSAF/VEX: Red Hat's per-release statement on every CVE, including what has no fix.

OSV carries Red Hat-family advisories (RHSA, RLSA, ALSA) once a fix ships.  Until then, and for issues Red Hat
will not fix, only Red Hat's VEX documents say that a RHEL release is affected: "Affected", "Fix deferred",
"Will not fix", "Out of support scope", "Under investigation", or "not affected" with a justification.  This
source stores those statements for the RHEL major releases as ``vendor`` rows (ecosystem ``RHEL:<major>``,
package = source package), and correlation uses them for RHEL and its rebuilds when the host's own distribution
has no statement (see ``Correlator._eval_vendor``).  Fixed versions still come from OSV.

Bootstrap (once, by the admin, because the full archive is zstd-compressed and Python's standard library has no
zstd before 3.14)::

    curl -O https://security.access.redhat.com/data/csaf/v2/vex/$(curl -s .../archive_latest.txt)  (+ .asc)
    gpgv --keyring redhat.kbx csaf_vex_<date>.tar.zst.asc csaf_vex_<date>.tar.zst
    zstd -dc csaf_vex_<date>.tar.zst | fleetvuln feeds import redhat-vex -

After that every cycle fetches the documents listed in ``changes.csv`` since the bootstrap, and each document's
OpenPGP signature is verified against Red Hat Product Security's key, pinned by fingerprint, before it is used.
"""
from __future__ import annotations

import json
import os
import re
import tarfile
from datetime import datetime, timedelta
from typing import Any, Optional

from ..db import now
from .base import FeedError, Source
from .openpgp import SignatureError, load_key, verify_detached

DEFAULT_BASE = "https://security.access.redhat.com/data/csaf/v2/vex"
KEY_URL = "https://security.access.redhat.com/data/97f5eac4.txt"
# Red Hat Product Security, RSA 4096, as published in provider-metadata.json
FINGERPRINT = "77E79ABE93673533ED09EBE2DCE3823597F5EAC4"
RHEL_COMPATIBLE = ("rhel", "rocky", "almalinux", "centos", "ol", "scientific")
ECO = "RHEL"
MAX_DOC = 64 << 20
MAX_DELTA = 20000            # more changed documents than this: re-bootstrap from the latest archive
MAX_ARCHIVE_DOCS = 500_000
BOOTSTRAP_HINT = ("not bootstrapped: verify and import the archive once, e.g. "
                  "zstd -dc csaf_vex_<date>.tar.zst | fleetvuln feeds import redhat-vex -  (docs/feeds-redhat-vex.md)")

_PRODUCT = re.compile(r"^red_hat_enterprise_linux_(\d{1,2}):([A-Za-z0-9][A-Za-z0-9._+:~-]{0,200})$")
_PACKAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+~-]{0,100}$")
_PATH = re.compile(r"^\d{4}/cve-\d{4}-\d{4,7}\.json$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")

# statement -> (vendor_status); ranked so one package with several statements keeps the most actionable one
RANK = {"affected": 5, "fix-deferred": 5, "will-not-fix": 4, "out-of-support": 4, "under-investigation": 3,
        "not-affected": 1}


def _ts(value: Any) -> str:
    """'2026-11-26T14:29:28+00:00' -> '2026-11-26T14:29:28' (UTC as published; compared as text)."""
    m = _TS.match(value) if isinstance(value, str) else None
    return m.group(0) if m else ""


def _affected_status(category: str, details: str) -> str:
    d = (details or "").strip().lower()
    if category == "no_fix_planned":
        return "out-of-support" if "support" in d else "will-not-fix"
    if category == "none_available" and "defer" in d:
        return "fix-deferred"
    return "affected"


def _package(component: str) -> Optional[tuple[str, bool]]:
    """'vim.src' -> ('vim', True); 'httpd-devel::httpd:2.4' -> ('httpd-devel', False); flatpaks/containers -> None."""
    if component.endswith(".src"):
        name, src = component[:-4], True
    else:
        name, src = component.split("::", 1)[0], False
    return (name, src) if _PACKAGE.match(name) else None


def doc_rows(doc: dict) -> tuple[Optional[str], list, dict, str]:
    """A CSAF VEX document -> (cve, vendor rows for RHEL major releases, vuln fields, modified)."""
    if not isinstance(doc, dict):
        raise ValueError("not a CSAF document")
    meta = doc.get("document") if isinstance(doc.get("document"), dict) else {}
    tracking = meta.get("tracking") if isinstance(meta.get("tracking"), dict) else {}
    modified = _ts(tracking.get("current_release_date"))
    vulns = doc.get("vulnerabilities")
    if not isinstance(vulns, list) or not vulns or not isinstance(vulns[0], dict):
        raise ValueError("no vulnerability in the document")
    v = vulns[0]
    cve = v.get("cve")
    if not isinstance(cve, str) or not _CVE.match(cve):
        return None, [], {}, modified
    remedy: dict = {}
    for r in v.get("remediations") or []:
        if isinstance(r, dict):
            for p in r.get("product_ids") or []:
                if isinstance(p, str) and p.startswith("red_hat_enterprise_linux_"):
                    remedy.setdefault(p, (str(r.get("category") or ""), str(r.get("details") or "")[:120]))
    impact: dict = {}
    for t in v.get("threats") or []:
        if isinstance(t, dict) and t.get("category") == "impact":
            for p in t.get("product_ids") or []:
                impact.setdefault(p, str(t.get("details") or "")[:20])
    justification: dict = {}
    for f in v.get("flags") or []:
        if isinstance(f, dict):
            for p in f.get("product_ids") or []:
                justification.setdefault(p, str(f.get("label") or "")[:60])
    best: dict = {}
    status_lists = v.get("product_status") if isinstance(v.get("product_status"), dict) else {}
    for key in ("known_affected", "under_investigation", "known_not_affected"):
        groups: dict = {}
        for p in status_lists.get(key) or []:
            m = _PRODUCT.match(p) if isinstance(p, str) else None
            pk = m and _package(m.group(2))
            if pk:
                groups.setdefault(m.group(1), []).append((pk[0], pk[1], p))
        for major, items in groups.items():
            srcs = [i for i in items if i[1]]
            for name, _, pid in (srcs or items):  # source packages when listed; else the binaries
                if key == "known_affected":
                    category, detail = remedy.get(pid, ("none_available", "Affected"))
                    st = _affected_status(category, detail)
                elif key == "under_investigation":
                    st, detail = "under-investigation", ""
                else:
                    st, detail = "not-affected", justification.get(pid, "").replace("_", " ")
                k = (major, name)
                if k not in best or RANK[st] > RANK[best[k]["meta"]["vendor_status"]]:
                    best[k] = {"kind": "vendor", "ecosystem": f"{ECO}:{major}", "package": name, "scheme": "rpm",
                               "ranges": [{"introduced": "0"}] if st != "not-affected" else [], "versions": [],
                               "status": "not-affected" if st == "not-affected" else "unfixed",
                               "meta": {"vendor_status": st, "detail": detail, "impact": impact.get(pid, "")}}
    notes = {n.get("category"): n.get("text") for n in v.get("notes") or [] if isinstance(n, dict)}
    fields: dict = {"summary": str(notes.get("description") or v.get("title") or "")[:1000],
                    "published": _ts(v.get("release_date")) or None}
    for s in v.get("scores") or []:
        vec = ((s or {}).get("cvss_v3") or {}).get("vectorString") if isinstance(s, dict) else None
        if isinstance(vec, str) and vec.startswith("CVSS:3"):
            fields.update(cvss_vector=vec, cvss_version="3.x")
            break
    sev = ((meta.get("aggregate_severity") or {}).get("text") if isinstance(meta.get("aggregate_severity"), dict)
           else None)
    if isinstance(sev, str) and sev:
        fields["distro_priority"] = {"Red Hat": sev[:20]}
    return cve, [best[k] for k in sorted(best)], fields, modified


class RedHatVEXSource(Source):
    name = "redhat-vex"
    default_enabled = True

    @property
    def base(self) -> str:
        return self.cfg.get("base_url", DEFAULT_BASE).rstrip("/")

    def fleet_has_rhel(self) -> bool:
        return bool(self.db.one(f"SELECT 1 FROM hosts WHERE os_id IN ({','.join('?' * len(RHEL_COMPATIBLE))}) LIMIT 1",
                                RHEL_COMPATIBLE))

    # ------------------------------------------------------------------ storage
    def import_doc(self, doc: dict) -> bool:
        cve, rows, fields, modified = doc_rows(doc)
        if not cve:
            return False
        adv = f"{self.name}:{cve}"
        if not rows and self.db.one("SELECT 1 FROM advisories WHERE id=?", (adv,)) is None:
            return False  # nothing about RHEL in it: not worth a record
        return self.store.put_advisory(adv, self.name, modified or None, [cve], rows, fields)

    def withdraw(self, cve: str, ts: str) -> bool:
        adv = f"{self.name}:{cve}"
        if self.db.one("SELECT 1 FROM advisories WHERE id=? AND withdrawn IS NULL", (adv,)) is None:
            return False
        return self.store.put_advisory(adv, self.name, ts or None, [cve], [], {}, withdrawn=ts or now())

    # ------------------------------------------------------------------ bootstrap
    def import_archive(self, path: str, log=print, stream=None) -> dict:
        """Import the (decompressed) VEX archive: a tar file, ``-`` with ``stream`` (stdin), or a directory."""
        n = changed = errors = 0
        newest = ""

        def one(data: bytes, name: str):
            nonlocal n, changed, errors, newest
            n += 1
            if n > MAX_ARCHIVE_DOCS:
                raise FeedError(f"redhat-vex: more than {MAX_ARCHIVE_DOCS} documents; refusing the archive")
            try:
                doc = json.loads(data)
                changed += self.import_doc(doc)
                newest = max(newest, _ts(((doc.get("document") or {}).get("tracking") or {}).get("current_release_date")))
            except (ValueError, KeyError, TypeError, AttributeError) as e:
                errors += 1
                if errors <= 5:
                    log(f"redhat-vex: skip {name}: {e}")
            if n % 5000 == 0:
                log(f"redhat-vex: {n} documents, {changed} with RHEL statements changed")

        if os.path.isdir(path):
            for root, _, files in os.walk(path):
                for fn in sorted(files):
                    if re.match(r"^cve-\d{4}-\d{4,7}\.json$", fn):
                        fp = os.path.join(root, fn)
                        if os.path.getsize(fp) <= MAX_DOC:
                            with open(fp, "rb") as fh:
                                one(fh.read(), fp)
        else:
            src = stream if path == "-" else None
            with (tarfile.open(fileobj=src, mode="r|*") if src is not None else tarfile.open(path, mode="r|*")) as tf:
                for m in tf:
                    if not m.isfile() or not _PATH.match(m.name.lstrip("./")) or m.size > MAX_DOC:
                        continue
                    f = tf.extractfile(m)
                    if f is not None:
                        one(f.read(), m.name)
        if not n:
            raise FeedError("redhat-vex: no VEX documents found (expected the decompressed csaf_vex_<date>.tar)")
        # changes after the archive was built are fetched by the next sync; a day of overlap is harmless (no-ops)
        cursor = (datetime.strptime(newest, "%Y-%m-%dT%H:%M:%S") - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S") \
            if newest else ""
        res = {"mode": "bootstrap", "documents": n, "changed": changed, "errors": errors, "cursor": cursor}
        self.save_state(cursor=cursor or None, last_run=now(), last_success=now(), status="ok", error=None, stats=res)
        log(f"redhat-vex: bootstrap {res}")
        return res

    # ------------------------------------------------------------------ delta
    def key(self):
        fp = (self.cfg.get("key_fingerprint") or FINGERPRINT).replace(" ", "").upper()
        if self.cfg.get("key_file"):
            with open(self.cfg["key_file"], encoding="ascii", errors="replace") as fh:
                return load_key(fh.read(), fp)
        cached = self.db.one("SELECT value FROM meta WHERE key='redhat_vex_key'")
        if cached:
            try:
                return load_key(cached["value"], fp)
            except SignatureError:
                pass  # the pinned fingerprint changed: fetch again
        text = self.fetcher.get_bytes(self.cfg.get("key_url", KEY_URL)).decode("ascii", "replace")
        k = load_key(text, fp)  # refuses any key but the pinned one
        with self.db.tx() as c:
            c.execute("INSERT INTO meta(key, value) VALUES('redhat_vex_key', ?) ON CONFLICT(key) DO UPDATE SET"
                      " value=excluded.value", (text,))
        return k

    def _csv(self, leaf: str, since: str) -> list:
        raw = self.fetcher.get_bytes(f"{self.base}/{leaf}").decode("utf-8", "replace")
        out = []
        for line in raw.splitlines():
            parts = [p.strip().strip('"') for p in line.split(",")]
            if len(parts) == 2 and _PATH.match(parts[0]) and _ts(parts[1]) > since:
                out.append((_ts(parts[1]), parts[0]))
        return sorted(out)

    def sync(self, full: bool = False, log=print) -> dict:
        if not self.fleet_has_rhel() and not self.cfg.get("always"):
            log("redhat-vex: no RHEL-family hosts in the inventory; nothing to do")
            return {"skipped": "no RHEL-family hosts"}
        cursor = self.state().get("cursor")
        if not cursor:
            log(f"redhat-vex: {BOOTSTRAP_HINT}")
            self.save_state(last_run=now(), status="not-bootstrapped", error=BOOTSTRAP_HINT)
            return {"skipped": BOOTSTRAP_HINT}
        self.save_state(last_run=now(), status="running")
        try:
            res = self._delta(cursor, log)
        except Exception as e:
            self.save_state(status="error", error=str(e)[:500])
            raise
        st = "ok" if not res["failed"] else "partial"
        err = None if not res["failed"] else "; ".join(res.pop("failures"))[:500]
        res.pop("failures", None)
        self.save_state(cursor=res["cursor"], last_success=now(), status=st, error=err, stats=res)
        return res

    def _delta(self, cursor: str, log) -> dict:
        todo = self._csv("changes.csv", cursor)
        gone = self._csv("deletions.csv", cursor)
        if len(todo) > MAX_DELTA:
            raise FeedError(f"redhat-vex: {len(todo)} documents changed since {cursor}; re-bootstrap from the latest "
                            "archive instead")
        key = self.key() if todo else None
        changed = withdrawn = 0
        failed: list = []
        for ts, path in todo:
            try:
                data = self.fetcher.get_bytes(f"{self.base}/{path}")
                if len(data) > MAX_DOC:
                    raise FeedError("document too large")
                sig = self.fetcher.get_bytes(f"{self.base}/{path}.asc").decode("ascii", "replace")
                verify_detached(data, sig, key)
                changed += self.import_doc(json.loads(data))
            except (FeedError, SignatureError, ValueError) as e:
                failed.append((ts, f"{path}: {e}"))
        for ts, path in gone:
            cve = os.path.basename(path)[:-5].upper()
            if _CVE.match(cve):
                withdrawn += self.withdraw(cve, ts)
        new_cursor = max([cursor] + [t for t, _ in todo] + [t for t, _ in gone])
        if failed:  # never move past a document that could not be fetched or verified: it is retried next time
            oldest = min(t for t, _ in failed)
            new_cursor = max([cursor] + [t for t, _ in todo + gone if t < oldest])
        bad_sig = sum(1 for _, m in failed if "signature" in m or "signed by" in m or "fingerprint" in m)
        log(f"redhat-vex: {len(todo)} changed since {cursor}, {changed} applied, {withdrawn} withdrawn, "
            f"{len(failed)} failed ({bad_sig} signature)")
        res = {"mode": "delta", "fetched": len(todo), "changed": changed, "withdrawn": withdrawn,
               "failed": len(failed), "bad_signatures": bad_sig, "cursor": new_cursor,
               "failures": [m for _, m in failed[:5]]}
        if self.store.stale:
            res["stale_skipped"] = self.store.stale
        return res
