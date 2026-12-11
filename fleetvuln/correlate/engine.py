"""Correlation: which hosts/components are affected by which vulnerabilities.

Verdicts (R-CORR-2): ``affected`` / ``possibly-affected`` / ``not-affected``
/ ``unknown``.  Every verdict carries an explanation built only from stored
inputs, so the same inputs always give the same verdict (R-CORR-6).

Strategies are chosen per component class (R-CORR-5) and can be extended via
the plugin registry:

* ``distro-package`` (managed packages, distro kernels): compare against the
  distribution's *fixed-in* version, so backported fixes are honoured
  (R-CORR-3).  When the distribution has no statement for this release (EOL,
  unsupported, or not yet triaged), fall back to the upstream version with a
  graded verdict instead of silently passing.
* ``upstream`` (source builds, firmware, custom kernels): compare against
  upstream ranges (NVD CPE, CNA data, local advisories); distro backports do
  not apply and the explanation says so (R-CORR-4).
* ``ecosystem`` (PyPI, npm, ...): OSV ecosystem ranges.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from ..db import Database, loads, parse_ts
from ..inventory import _load as _load_data, KERNEL_BINARY_RE, KNOWN, host_is_stale, match_ecosystems, upstream_identity
from ..versions import compare, in_range

# Bump when matching/evaluation logic changes in a way that can change existing findings: the next cycle then
# re-evaluates every host once (data-table changes are detected automatically, see cycle.rules_fingerprint).
RULES_VERSION = 8  # 2: distribution triage notes (Debian tracker); 3: vendor statements (Red Hat VEX);
#                   4: package origin (third-party packages are not judged by the distribution), snap stubs;
#                   5: builds of backporting vendors (deb.sury.org, PPAs) matched upstream are possibly-affected
#                   6: kernel flaws in blocked protocol modules, flaws in optional modules not enabled (weak evidence)
#                   7: a kernel module or subsystem is attributed from the fix's subsystem path, not a passing mention
#                   8: an extension matched only by a CPE with no version bound is weak evidence; paid editions apart

KERNEL_SUBSYSTEMS = _load_data("kernel_subsystems.json")["subsystems"]
AUTOLOAD_MODULES = [dict(m, _re=[re.compile(p, re.I) for p in m["patterns"]])
                    for m in _load_data("kernel_subsystems.json").get("autoload_modules", [])]
PRODUCT_FEATURES = {name: {f: [re.compile(p, re.I) for p in pats] for f, pats in e["features"].items()}
                    for name, e in _load_data("known_components.json").items()
                    if isinstance(e, dict) and e.get("features")}
ORIGINS = _load_data("package_origins.json")
_SNAP_STUB = re.compile(r"^\d+snap\d+$")  # Ubuntu transitional debs that only install the snap: '1snap1'


def package_origin(comp, os_id: str) -> Optional[str]:
    """Who built an installed package, when it is not the distribution: a label such as 'NodeSource'.

    None means the distribution (or no evidence otherwise): its advisories apply as before.
    """
    if comp["class"] != "package":
        return None
    extra = loads(comp["extra"], {}) or {}
    if comp["pkg_type"] == "deb":
        cfg = ORIGINS["deb"]
        version = comp["version"] or ""
        for marker, label in cfg["version_markers"].items():
            if marker in version:
                return label
        m = re.search(r"@([A-Za-z0-9.-]+)>?\s*$", extra.get("maintainer") or "")
        if m:
            dom = m.group(1).lower()
            for d, label in cfg["vendor_domains"].items():
                if dom == d or dom.endswith("." + d):
                    return label
        return None
    if comp["pkg_type"] == "rpm":
        vendor = (extra.get("vendor") or "").strip()
        ours = ORIGINS["rpm"]["distribution_vendors"].get(os_id or "")
        if vendor and ours is not None and not any(vendor.startswith(v) for v in ours):
            return vendor[:80]
    return None


def is_snap_stub(comp) -> bool:
    return comp["class"] == "package" and comp["pkg_type"] == "deb" and \
        bool(_SNAP_STUB.match(upstream_version(comp["version"] or "", "deb")))
for _s in KERNEL_SUBSYSTEMS:
    _s["_re"] = [re.compile(p, re.I) for p in _s["patterns"]]

AFFECTED, POSSIBLY, NOT_AFFECTED, UNKNOWN = "affected", "possibly-affected", "not-affected", "unknown"
VERDICTS = (AFFECTED, POSSIBLY, NOT_AFFECTED, UNKNOWN)

# distribution triage statuses (Debian security tracker) and what they mean for the admin
NOTE_MEANING = {
    "no-dsa": "no security advisory will be issued for this release; a fix may come with a point release",
    "ignored": "the security team decided not to fix this in this release",
    "postponed": "the fix is postponed to a later update",
    "end-of-life": "the package no longer receives security support in this release",
    "undetermined": "the security team has not yet determined whether this release is affected",
    "not-affected": "the security team states this release is not affected",
    "pending": "the security team is preparing a fix for this release",
    # vendor statements (Red Hat CSAF/VEX)
    "affected": "the vendor lists this release as affected and has no fix yet",
    "fix-deferred": "the vendor has deferred the fix; it may come with a later update",
    "will-not-fix": "the vendor decided not to fix this in this release",
    "out-of-support": "the issue is outside the vendor's support scope for this release",
    "under-investigation": "the vendor is still investigating whether this release is affected",
}
_VENDOR_RANK = {"affected": 5, "fix-deferred": 5, "will-not-fix": 4, "out-of-support": 4, "under-investigation": 3,
                "not-affected": 1}
VENDOR_RELEASES = {"rhel", "rocky", "almalinux", "centos", "ol", "scientific"}  # Red Hat VEX applies (RHEL major)


@dataclass
class Evaluation:
    vuln_id: str
    verdict: str
    strategy: str
    confidence: str = "high"
    rule: str = ""
    checks: list = field(default_factory=list)      # [{check, result, evidence}]
    evidence: list = field(default_factory=list)    # advisory rows used
    notes: list = field(default_factory=list)
    fix_version: Optional[str] = None
    remediation: Optional[dict] = None
    basis: Optional[str] = None                     # verdict suggested by stale data (verdict is then 'unknown')
    distro_rating: Optional[str] = None             # distribution's own urgency/priority for this issue
    weak_evidence: Optional[str] = None             # e.g. 'unbounded': matched only by a CPE without version bounds
    distro_note: Optional[dict] = None              # the distribution's triage for this release (Debian tracker)

    def explanation(self) -> dict:
        e = {"verdict": self.verdict, "strategy": self.strategy, "confidence": self.confidence, "rule": self.rule,
             "checks": self.checks, "evidence": self.evidence, "notes": self.notes}
        if self.basis:
            e["basis_verdict"] = self.basis
        if self.fix_version:
            e["fix_version"] = self.fix_version
        if self.distro_rating:
            e["distro_rating"] = self.distro_rating
        if self.weak_evidence:
            e["weak_evidence"] = self.weak_evidence
        if self.distro_note:
            e["distro_note"] = self.distro_note
        return e


@dataclass
class HostContext:
    host: Any
    ecosystems: list            # exact distro ecosystems present in the feeds
    lineage: Optional[str]
    pkg: Optional[str]
    eol: Optional[bool]
    eol_date: Optional[str]
    stale: bool
    families: list              # distro family prefixes, e.g. ['Debian']
    awaiting: list = field(default_factory=list)   # families whose advisory feed never synced
    vendor: list = field(default_factory=list)     # vendor statement ecosystems, e.g. ['RHEL:9'] for Rocky 9
    _facts: Optional[dict] = None

    @property
    def facts(self) -> dict:
        if self._facts is None:
            self._facts = loads(self.host["facts"], {}) or {}
        return self._facts

    @property
    def scheme(self) -> str:
        return {"deb": "dpkg", "rpm": "rpm", "apk": "apk"}.get(self.pkg or "", "generic")


def upstream_version(pkg_version: str, pkg_type: Optional[str]) -> str:
    """'1:9.2p1-2+deb12u3' -> '9.2p1'; '0:8.7p1-38.el9' -> '8.7p1'; '3.1.4-r5' -> '3.1.4'."""
    v = pkg_version.split(":", 1)[-1]
    if pkg_type in ("deb", "rpm", "apk") and "-" in v:
        v = v.rsplit("-", 1)[0]
    v = re.sub(r"[+~](dfsg|ds|repack|really)[0-9.]*.*$", "", v)
    return v


def _fmt_range(r: dict) -> str:
    lo = r.get("introduced", "0")
    lo_s = "any" if lo in ("0", "", None) else (">" if r.get("introduced_exclusive") else ">=") + lo
    if r.get("fixed"):
        return f"{lo_s}, <{r['fixed']}"
    if r.get("last_affected"):
        return f"{lo_s}, <={r['last_affected']}"
    if r.get("all_versions"):
        return "all versions (no bounds published)"
    return f"{lo_s}, no fix published"


class Correlator:
    def __init__(self, db: Database, policy: Optional[dict] = None):
        self.db = db
        self.policy = policy or {}
        d = self.policy.get("defaults", {})
        self.stale_days = int(d.get("stale_inventory_days", 7))
        self.unanalyzed_days = int(d.get("unanalyzed_window_days", 90))
        self._elsewhere: dict = {}
        self._vuln_cache: dict = {}
        self._synced: dict = {}
        self._notes: dict = {}
        try:
            from .. import plugins
            self.plugin_strategies = plugins.strategies({"plugins": db.get_config("plugins", {}) or {}})
        except Exception as e:  # a broken plugin must not stop correlation -- but it must not go unnoticed
            import sys
            print(f"fleetvuln: correlation strategy plugins failed to load ({type(e).__name__}: {e}); "
                  f"using built-in strategies only", file=sys.stderr)
            self.plugin_strategies = {}

    # ------------------------------------------------------------------ context
    def host_context(self, host) -> HostContext:
        d = loads(host["distro_ecosystems"], {}) or {}
        patterns = d.get("patterns", [])
        ecos = match_ecosystems(self.db, patterns)
        known = {r["ecosystem"] for r in self.db.q("SELECT ecosystem FROM ecosystem_stats")}
        ecos = [e for e in ecos if e in known]
        fams = sorted({p.split(":", 1)[0] for p in patterns})
        awaiting = [f for f in fams if not self._family_synced(f)]
        vendor = []
        major = re.match(r"(\d{1,2})", host["os_version"] or "")
        if (host["os_id"] or "") in VENDOR_RELEASES and major:
            vendor.append(f"RHEL:{major.group(1)}")
        return HostContext(host=host, ecosystems=ecos, lineage=d.get("lineage"), pkg=d.get("pkg"),
                           eol=None if host["eol"] is None else bool(host["eol"]), eol_date=d.get("eol_date"),
                           stale=host_is_stale(host, self.stale_days), families=fams, awaiting=awaiting,
                           vendor=vendor)

    def _family_synced(self, fam: str) -> bool:
        if fam not in self._synced:
            r = self.db.one("SELECT 1 FROM feed_state WHERE source=? AND last_success IS NOT NULL", (f"osv:{fam}",))
            if r is None:
                r = self.db.one("SELECT 1 FROM ecosystem_stats WHERE ecosystem LIKE ? LIMIT 1", (fam + ":%",))
            self._synced[fam] = r is not None
        return self._synced[fam]

    def vuln(self, vid: str):
        if vid not in self._vuln_cache:
            self._vuln_cache[vid] = self.db.one("SELECT * FROM vulns WHERE id=?", (vid,))
        return self._vuln_cache[vid]

    # ------------------------------------------------------------------ candidate rows
    def _rows(self, where: str, params: Iterable, vuln_ids: Optional[set] = None) -> dict[str, list]:
        sql = ("SELECT a.*, av.vuln_id FROM affected a JOIN advisory_vulns av ON av.advisory_id=a.advisory_id "
               f"WHERE {where}")
        out: dict[str, list] = {}
        for r in self.db.q(sql, params):
            if vuln_ids is not None and r["vuln_id"] not in vuln_ids:
                continue
            out.setdefault(r["vuln_id"], []).append(r)
        return out

    def distro_note(self, ctx: HostContext, comp, vid: str) -> Optional[dict]:
        """The distribution's triage note for this component's source package in the host's release, if any.

        A release's own line wins; otherwise the family-wide statement (the tracker's unstable line, which it
        applies to every release without a line of its own).  The family's 'unimportant' urgency always applies.
        """
        rels = [e for e in ctx.ecosystems if ":" in e]
        if not rels:
            return None
        if vid not in self._notes:
            self._notes[vid] = self.db.q("SELECT * FROM distro_notes WHERE vuln_id=?", (vid,))
        rows = self._notes[vid]
        if not rows:
            return None
        names = [n for n in (comp["source_name"], comp["name"]) if n]
        fams = {e.split(":", 1)[0] for e in rels}
        # one release can have a statement for its main archive and one for its Ubuntu Pro (ESM) packages:
        # the Pro one applies where Pro is enabled, the main archive's everywhere else
        pro_first = bool((loads(ctx.host["facts"], {}) or {}).get("ubuntu_pro"))
        order = {e: (0 if (":Pro:" in e) == pro_first else 1, i) for i, e in enumerate(rels)}
        for name in names:
            rel = min((r for r in rows if r["package"] == name and r["ecosystem"] in order),
                      key=lambda r: order[r["ecosystem"]], default=None)
            fam = next((r for r in rows if r["package"] == name and r["ecosystem"] in fams), None)
            if rel is None and fam is None:
                continue
            top = rel if rel is not None else fam
            urgency = (rel["urgency"] if rel is not None else "") or (fam["urgency"] if fam is not None else "")
            return {"source": top["source"], "ecosystem": top["ecosystem"], "package": name, "status": top["status"],
                    "reason": top["reason"], "urgency": urgency}
        return None

    def _apply_distro_note(self, ctx: HostContext, comp, ev: Evaluation) -> None:
        """Grade an 'affected' distro verdict with the security team's triage; the reason is always shown."""
        note = self.distro_note(ctx, comp, ev.vuln_id)
        if not note or ev.verdict not in (AFFECTED, POSSIBLY):
            return
        st, reason = note["status"], note["reason"]
        if note["urgency"] == "unimportant" and not ev.distro_rating:
            ev.distro_rating = "unimportant"
        if st not in NOTE_MEANING:
            if note["urgency"] == "unimportant":
                ev.distro_note = note
            return
        ev.distro_note = note
        where = f"{note['source']} ({note['ecosystem']}, {note['package']})"
        ev.checks.append({"check": "distro triage", "result": st + (f": {reason}" if reason else ""), "evidence": where})
        ev.notes.append(f"the distribution marks this {st}: {NOTE_MEANING[st]}" + (f" ({reason})" if reason else ""))
        if st == "not-affected":
            ev.verdict, ev.confidence = NOT_AFFECTED, "medium"
            ev.rule = "distribution security tracker: this release is not affected"
            ev.fix_version, ev.remediation = None, None
            return
        if st == "undetermined":
            ev.verdict, ev.confidence = POSSIBLY, "low"
            ev.rule = "distribution has not determined whether this release is affected"
        if ev.remediation is not None:
            ev.remediation["distro_status"] = st
            if ev.remediation.get("action") == "no-fix-available":
                ev.remediation["note"] = f"distribution: {st}" + (f" ({reason})" if reason else "") + \
                    f"; {NOTE_MEANING[st]}; consider mitigation"

    def distro_names(self, comp) -> list[str]:
        names = {comp["name"]}
        if comp["source_name"]:
            names.add(comp["source_name"])
        return sorted(names)

    def upstream_keys(self, comp) -> tuple[list[str], list[str]]:
        """(cpe vendor:product list, cna product names) for a component."""
        ident = upstream_identity(comp["upstream"] or comp["source_name"] or comp["name"])
        cpes = list(ident["cpe"])
        if comp["cpe"] and comp["cpe"] not in cpes:
            cpes.insert(0, comp["cpe"])
        cna = sorted({n.lower() for n in ident["cna"]} | ({ident["upstream"]} if ident["upstream"] in KNOWN else set()))
        return cpes, cna

    def has_upstream_identity(self, comp) -> bool:
        cpes, cna = self.upstream_keys(comp)
        return bool(cpes or cna)

    @staticmethod
    def is_kernel_package(comp) -> bool:
        """Installed kernel images/headers are represented by the running-kernel component."""
        if comp["class"] != "package":
            return False
        src = comp["source_name"] or ""
        if comp["pkg_type"] == "rpm":
            return comp["name"] == "kernel" or comp["name"].startswith("kernel-")
        return bool(KERNEL_BINARY_RE.match(comp["name"])) or src == "linux" or src.startswith("linux-signed") \
            or src.startswith("linux-hwe") or src.startswith("linux-lts")

    def candidates(self, ctx: HostContext, comp, vuln_ids: Optional[set] = None) -> dict[str, dict[str, list]]:
        """vuln_id -> {'distro': rows, 'upstream': rows, 'ecosystem': rows}"""
        out: dict[str, dict[str, list]] = {}

        def add(kind, rows):
            for vid, rs in rows.items():
                out.setdefault(vid, {}).setdefault(kind, []).extend(rs)

        cls = comp["class"]
        is_pkg = cls == "package" or (cls == "kernel" and comp["pkg_type"])
        third_party = is_pkg and package_origin(comp, ctx.host["os_id"] or "") is not None
        if is_pkg and not third_party:
            ecos = ctx.ecosystems
            if ecos:
                names = self.distro_names(comp)
                ph_e, ph_n = ",".join("?" * len(ecos)), ",".join("?" * len(names))
                add("distro", self._rows(f"a.ecosystem IN ({ph_e}) AND a.package IN ({ph_n})", [*ecos, *names], vuln_ids))
            if ctx.vendor:
                names = self.distro_names(comp)
                add("vendor", self._rows(f"a.kind='vendor' AND a.ecosystem IN ({','.join('?' * len(ctx.vendor))})"
                                         f" AND a.package IN ({','.join('?' * len(names))})",
                                         [*ctx.vendor, *names], vuln_ids))
        # packages fall back to upstream data only when their distro feed has synced (and lacks a statement);
        # before the first sync that would only produce noise -- it is reported as a coverage gap instead
        if cls in ("source-build", "firmware", "application") or (cls == "kernel" and not comp["pkg_type"]) or (
                is_pkg and comp["upstream"] in KNOWN and not ctx.awaiting) or (
                third_party and self.has_upstream_identity(comp)):
            cpes, cna = self.upstream_keys(comp)
            if cpes:
                add("upstream", self._rows(f"a.kind='upstream' AND a.package IN ({','.join('?' * len(cpes))})", cpes, vuln_ids))
            if cna:
                add("cna", self._rows(f"a.kind='cna' AND a.package IN ({','.join('?' * len(cna))})", cna, vuln_ids))
        if cls == "exposure":
            add("exposure", self._rows("a.kind='exposure' AND a.package=?", [comp["name"]], vuln_ids))
        if cls == "ecosystem" and comp["ecosystem"]:
            name = comp["name"]
            names = sorted({name, name.lower(), re.sub(r"[-_.]+", "-", name.lower())})
            add("ecosystem", self._rows(f"a.ecosystem=? AND a.package IN ({','.join('?' * len(names))})",
                                        [comp["ecosystem"], *names], vuln_ids))
        return out

    # ------------------------------------------------------------------ evaluation
    def evaluate(self, ctx: HostContext, comp, vid: str, rows: dict[str, list]) -> Evaluation:
        cls = comp["class"]
        ev = None
        plug = self.plugin_strategies.get(cls)
        if plug is not None:
            ev = plug(self, ctx, comp, vid, rows)
        if ev is not None:  # a plugin strategy decided
            pass
        elif cls == "ecosystem":
            ev = self._eval_ecosystem(comp, vid, rows.get("ecosystem", []))
        elif cls == "exposure":
            ev = self._eval_exposure(comp, vid, rows.get("exposure", []))
        elif cls == "package" and is_snap_stub(comp):
            ev = Evaluation(vid, NOT_AFFECTED, "distro-package", "high",
                            "transitional package: it only installs the snap and carries no code of its own")
            ev.checks.append({"check": "installed package", "result": f"{comp['name']} {comp['version']}",
                              "evidence": "version marks a snap transitional package"})
            ev.notes.append("the software is in the snap of the same name, which the inventory does not cover")
        elif cls == "package" and package_origin(comp, ctx.host["os_id"] or "") is not None:
            ev = self._eval_third_party(ctx, comp, vid, rows, package_origin(comp, ctx.host["os_id"] or ""))
        elif cls == "package" or (cls == "kernel" and comp["pkg_type"]):
            ev = self._eval_distro(ctx, comp, vid, rows)
        elif cls == "application":
            ev = self._eval_upstream(ctx, comp, vid, rows, origin="application")
        else:
            ev = self._eval_upstream(ctx, comp, vid, rows, origin="source-build")
        if cls == "kernel":
            self._kernel_notes(comp, ev)
            self._livepatch_note(ctx, ev)
            self._subsystem_gate(ctx, comp, vid, ev)
            self._module_gate(ctx, vid, ev)
        self._feature_gate(ctx, comp, vid, ev)
        if ctx.stale and ev.verdict in (AFFECTED, POSSIBLY, NOT_AFFECTED):
            last = ctx.host["last_inventory_at"] or "never"
            ev.notes.append(f"inventory is stale (last {last}); verdict reflects last known state: {ev.verdict}")
            ev.checks.append({"check": "inventory freshness", "result": "stale", "evidence": last})
            ev.basis = ev.verdict
            ev.verdict = UNKNOWN
            ev.confidence = "low"
        return ev

    def _range_hits(self, scheme: str, version: str, row) -> tuple[bool, bool, Optional[dict]]:
        """(inside, confident, matched range)"""
        ranges = loads(row["ranges"], [])
        versions = loads(row["versions"], [])
        for r in ranges:
            inside, ok = in_range(scheme, version, r.get("introduced"), r.get("fixed"), r.get("last_affected"),
                                  r.get("introduced_exclusive", False))
            if inside:
                return True, ok, r
        for v in versions:
            c, ok = compare(scheme, version, v)
            if c == 0:
                return True, True, {"exact": v}
        if not ranges and not versions:
            return True, False, {"all_versions": True}
        return False, True, None

    def _row_evidence(self, row, matched: Optional[dict] = None, result: str = "") -> dict:
        e = {"advisory": row["advisory_id"], "ecosystem": row["ecosystem"], "package": row["package"],
             "ranges": [_fmt_range(r) for r in loads(row["ranges"], [])][:6], "result": result}
        meta = loads(row["meta"], {})
        if meta.get("availability"):
            e["availability"] = meta["availability"]
        if meta.get("conditional"):
            e["conditional"] = True
        if matched:
            e["matched"] = _fmt_range(matched) if "exact" not in matched else f"=={matched['exact']}"
        return e

    def _eval_distro(self, ctx: HostContext, comp, vid: str, rows: dict[str, list]) -> Evaluation:
        scheme = ctx.scheme
        version = comp["version"]
        ev = Evaluation(vid, NOT_AFFECTED, "distro-package")
        if comp["pkg_type"] in ("deb", "apk") and comp["source_version"] and comp["class"] == "package":
            version = comp["source_version"]
        ev.checks.append({"check": "installed version", "result": version,
                          "evidence": f"{comp['pkg_type']} {comp['name']}" + (f" (source {comp['source_name']})" if comp["source_name"] and comp["source_name"] != comp["name"] else "")})
        if not version:
            ev.verdict, ev.confidence, ev.rule = UNKNOWN, "low", "no installed version recorded"
            return ev
        drows = rows.get("distro", [])
        if drows:
            ev.rule = "distro fixed-in comparison (backport-aware)"
            hits, fixes, unsure = [], [], False
            for r in drows:
                inside, ok, m = self._range_hits(scheme, version, r)
                rng = loads(r["ranges"], [])
                for x in rng:
                    if x.get("fixed"):
                        fixes.append(x["fixed"])
                ev.evidence.append(self._row_evidence(r, m, "affected" if inside else "not affected"))
                if inside:
                    hits.append((r, m))
                    unsure |= not ok
            if hits:
                ev.verdict = AFFECTED if not unsure else POSSIBLY
                for r, _ in hits:
                    urg = loads(r["meta"], {}).get("urgency")
                    if urg and urg != "not yet assigned":
                        ev.distro_rating = urg.rstrip("*")
                        break
                fix = None
                for r, m in hits:
                    if m and m.get("fixed") and (fix is None or compare(scheme, m["fixed"], fix)[0] > 0):
                        fix = m["fixed"]
                ev.fix_version = fix
                pro_only = all("Pro" in r["ecosystem"] for r, _ in hits)
                if fix:
                    via = "Ubuntu Pro (ESM) repository" if pro_only else "distribution update"
                    ev.remediation = {"action": "upgrade-package", "package": comp["source_name"] or comp["name"],
                                      "to": fix, "via": via}
                    if pro_only and not loads(ctx.host["facts"], {}).get("ubuntu_pro"):
                        ev.notes.append("fix published only for Ubuntu Pro/ESM; this host has no ESM source configured")
                else:
                    ev.remediation = {"action": "no-fix-available", "package": comp["source_name"] or comp["name"],
                                      "note": "distribution lists the package as affected with no fix yet; consider mitigation"}
                ev.checks.append({"check": "distro fixed-in", "result": f"installed {version} < fixed {fix}" if fix else "no fixed version published",
                                  "evidence": ", ".join(sorted({r['advisory_id'] for r, _ in hits}))})
            else:
                ev.verdict = NOT_AFFECTED
                ev.checks.append({"check": "distro fixed-in", "result": f"installed {version} is not in any affected range"
                                  + (f" (fixed in {', '.join(sorted(set(fixes))[:4])})" if fixes else ""),
                                  "evidence": ", ".join(sorted({r['advisory_id'] for r in drows}))})
            self._apply_distro_note(ctx, comp, ev)
            if ctx.lineage:
                ev.confidence = "medium" if ev.confidence == "high" else ev.confidence
                ev.notes.append(f"advisory data borrowed from related distribution '{ctx.lineage}' (rebuild); package builds may differ")
            if ctx.eol:
                ev.notes.append(f"OS release is end-of-life (since {ctx.eol_date}); newer fixes will not be published for it")
            return ev
        if rows.get("vendor"):  # no statement from the distribution itself, but one from the vendor it rebuilds
            return self._eval_vendor(ctx, comp, ev, rows["vendor"])
        # no statement from the distribution for this release
        ev.checks.append({"check": "distro statement for this release", "result": "none",
                          "evidence": ", ".join(ctx.ecosystems) or "no distro advisory source covers this OS"})
        elsewhere = self._known_elsewhere(ctx, comp, vid)
        if elsewhere and not ctx.eol and ctx.ecosystems:
            ev.verdict, ev.confidence = NOT_AFFECTED, "medium"
            ev.rule = "distro tracker lists other releases but not this one"
            ev.checks.append({"check": "same distro, other releases", "result": "listed", "evidence": elsewhere})
            return ev
        up = self._eval_upstream(ctx, comp, vid, rows, origin="package-fallback",
                                 version=upstream_version(version, comp["pkg_type"]))
        up.checks = ev.checks + up.checks
        if up.verdict == AFFECTED:
            pub = (self.vuln(vid)["published"] or "") if self.vuln(vid) else ""
            if ctx.eol and ctx.eol_date and pub and pub[:10] > ctx.eol_date:
                up.rule = "EOL release, vulnerability published after end-of-life: no vendor fix can exist"
                up.notes.append(f"published {pub[:10]} after EOL {ctx.eol_date}")
            else:
                up.verdict, up.confidence = POSSIBLY, "low"
                up.rule = "no distro statement; upstream version is in the vulnerable range; a vendor backport may exist"
            up.remediation = {"action": "upgrade-or-replace", "package": comp["source_name"] or comp["name"], "note": "no distribution fix is tracked for this release"
                              + ("; OS is EOL: upgrade the OS or rebuild the component" if ctx.eol else "")}
        if not ctx.ecosystems:
            up.notes.append("no distribution advisory feed covers this OS release; upstream comparison only")
        return up

    def _eval_third_party(self, ctx: HostContext, comp, vid: str, rows: dict, origin: str) -> Evaluation:
        """A package built by someone other than the distribution (#45): the distribution's fixed-in data does
        not describe it, in either direction. It is compared with upstream data, like a source build."""
        version = upstream_version(comp["version"] or "", comp["pkg_type"])
        ev = self._eval_upstream(ctx, comp, vid, rows, origin="third-party-package", version=version)
        ev.checks.insert(0, {"check": "package origin", "result": f"not the distribution's build: {origin}",
                             "evidence": f"{comp['name']} {comp['version']}"})
        ev.notes.append(f"package from {origin}, not from the distribution: the distribution's advisories do not "
                        "apply to it; compared with upstream version ranges")
        if ev.verdict in (AFFECTED, POSSIBLY) and origin in ORIGINS.get(comp["pkg_type"], {}).get(
                "backporting_vendors", ()):
            # the vendor patches older branches in place: the upstream version alone does not show the fix
            ev.verdict, ev.confidence = POSSIBLY, "low"
            ev.weak_evidence = ev.weak_evidence or "vendor-backports"
            ev.rule = f"upstream version is in the vulnerable range; {origin} backports security fixes"
            ev.checks.append({"check": "vendor backports", "result": f"{origin} carries security fixes into older "
                              "branches: the version alone does not show whether this one is fixed",
                              "evidence": origin})
            ev.notes.append(f"check the package changelog for {vid} (e.g. zgrep {vid} "
                            f"/usr/share/doc/{comp['name']}/changelog.Debian.gz): listed means fixed in this build")
        if ev.verdict == AFFECTED or ev.weak_evidence == "vendor-backports":
            if ev.verdict == AFFECTED:
                ev.confidence = "medium" if ev.confidence == "high" else ev.confidence
            ev.remediation = {"action": "upgrade-package", "package": comp["name"],
                              "note": f"update it from {origin}'s repository; the distribution's updates do not "
                                      "replace it"}
        return ev

    def _eval_vendor(self, ctx: HostContext, comp, ev: Evaluation, vrows: list) -> Evaluation:
        """The vendor's per-release statement (Red Hat CSAF/VEX), used when the host's distribution has none.

        A source-package statement wins over binary ones; among those the most actionable status is kept.
        """
        src = [r for r in vrows if r["package"] == comp["source_name"]] or vrows
        r = max(src, key=lambda x: _VENDOR_RANK.get(loads(x["meta"], {}).get("vendor_status"), 0))
        meta = loads(r["meta"], {}) or {}
        st, detail = meta.get("vendor_status") or "affected", meta.get("detail") or ""
        rebuild = (ctx.host["os_id"] or "") != "rhel"
        ev.distro_note = {"source": r["advisory_id"].split(":", 1)[0], "ecosystem": r["ecosystem"],
                          "package": r["package"], "status": st, "reason": detail, "urgency": ""}
        if meta.get("impact"):
            ev.distro_rating = meta["impact"].lower()
        ev.evidence.append(self._row_evidence(r, None, "not affected" if st == "not-affected" else "affected"))
        ev.checks.append({"check": "vendor statement", "result": st + (f": {detail}" if detail and detail.lower() != st.replace("-", " ") else ""),
                          "evidence": f"{r['advisory_id']} ({r['ecosystem']}, {r['package']})"})
        ev.rule = f"vendor statement for this major release ({r['ecosystem']})"
        if rebuild:
            ev.notes.append(f"statement for Red Hat Enterprise Linux {r['ecosystem'].split(':', 1)[1]}; "
                            f"{ctx.host['os_id']} rebuilds its sources, and its own advisories take precedence")
        if st == "not-affected":
            ev.verdict, ev.confidence = NOT_AFFECTED, "medium" if rebuild else "high"
            return ev
        ev.notes.append(f"{NOTE_MEANING.get(st, st)}" + (f" ({detail})" if detail and detail.lower() != st else ""))
        if st == "under-investigation":
            ev.verdict, ev.confidence = POSSIBLY, "low"
        else:
            ev.verdict, ev.confidence = AFFECTED, "medium" if rebuild else "high"
        ev.remediation = {"action": "no-fix-available", "package": comp["source_name"] or comp["name"],
                          "distro_status": st,
                          "note": f"vendor: {st}; {NOTE_MEANING.get(st, st)}; consider mitigation"}
        if meta.get("workaround"):  # third-party text: data, shown as the vendor's suggestion
            ev.remediation["vendor_mitigation"] = meta["workaround"]
            ev.notes.append("the vendor suggests a mitigation (see remediation.vendor_mitigation)")
        if ctx.eol:
            ev.notes.append(f"OS release is end-of-life (since {ctx.eol_date}); newer fixes will not be published for it")
        return ev

    def _known_elsewhere(self, ctx: HostContext, comp, vid: str) -> Optional[str]:
        if not ctx.families:
            return None
        names = self.distro_names(comp)
        key = (vid, tuple(ctx.families), tuple(names))
        if key not in self._elsewhere:
            likes = " OR ".join("p.ecosystem LIKE ?" for _ in ctx.families)
            r = self.db.one(
                "SELECT p.ecosystem FROM distro_presence p JOIN advisory_vulns av ON av.advisory_id=p.advisory_id"
                f" WHERE av.vuln_id=? AND p.package IN ({','.join('?' * len(names))}) AND ({likes}) LIMIT 1",
                [vid, *names, *[f + ":%" for f in ctx.families]])
            self._elsewhere[key] = r["ecosystem"] if r else None
        return self._elsewhere[key]

    def _eval_upstream(self, ctx: HostContext, comp, vid: str, rows: dict[str, list], origin: str,
                       version: Optional[str] = None) -> Evaluation:
        version = version if version is not None else (comp["version"] or "")
        ev = Evaluation(vid, NOT_AFFECTED, "upstream")
        if origin == "application":
            ev.notes.append(f"web application found by its profile ({comp['detection'] or 'app profile'}): "
                            "distribution updates do not cover it; update it from its vendor")
        if origin in ("source-build", "application"):
            if origin == "source-build":
                ev.notes.append("source-built/custom component: distribution patches cannot remediate it; "
                                "upgrade or rebuild from upstream")
            ev.checks.append({"check": "component", "result": f"{comp['name']} {version or '?'}",
                              "evidence": f"{comp['path'] or ''} ({comp['detection'] or 'unknown detection'})".strip()})
        upstream_rows = rows.get("upstream", [])
        cna_rows = rows.get("cna", [])
        use = upstream_rows or cna_rows
        src = "NVD CPE" if upstream_rows else "CNA (CVE record)"
        if not use and rows.get("keyword"):
            ev.verdict, ev.confidence = POSSIBLY, "low"
            ev.rule = "vulnerability not yet analyzed (no CPE/version data); description names this component"
            ev.evidence.extend(rows["keyword"])
            return ev
        if not use:
            ev.rule = "no upstream applicability data"
            return ev
        if not version:
            ev.verdict, ev.confidence, ev.rule = UNKNOWN, "low", "component version unknown"
            ev.checks.append({"check": "component version", "result": "missing", "evidence": comp["detection"] or ""})
            return ev
        hits = []
        unsure = False
        for r in use:
            inside, ok, m = self._range_hits("generic", version, r)
            ev.evidence.append(self._row_evidence(r, m, "affected" if inside else "not affected"))
            if inside:
                hits.append((r, m))
                unsure |= (not ok) or bool(m and m.get("all_versions")) or bool(loads(r["meta"], {}).get("conditional"))
        ev.rule = f"upstream version comparison ({src})"
        if not hits:
            ev.verdict = NOT_AFFECTED
            ev.checks.append({"check": "upstream range", "result": f"{version} outside all published ranges", "evidence": src})
            return ev
        ev.verdict = AFFECTED if not unsure else POSSIBLY
        ev.confidence = "high" if not unsure else "low"
        fix = None
        for _, m in hits:
            if m and m.get("fixed") and (fix is None or compare("generic", m["fixed"], fix)[0] > 0):
                fix = m["fixed"]
        ev.fix_version = fix
        ev.checks.append({"check": "upstream range", "result": f"{version} inside " + "; ".join(
            _fmt_range(m) if m and "exact" not in m else f"=={m['exact']}" for _, m in hits[:3]), "evidence": src})
        if unsure:
            ev.notes.append("range is unbounded, platform-conditional, or the version could not be ordered with certainty")
        if all(m and m.get("all_versions") for _, m in hits):
            ev.weak_evidence = "unbounded"  # no version constraint at all: weakest possible match
        if origin == "application":
            last = [m["last_affected"] for _, m in hits if m and m.get("last_affected")]
            ev.remediation = {"action": "upgrade-application", "component": comp["name"], "path": comp["path"],
                              "to": fix or (f"> {last[0]}" if last else None)}
        if origin == "source-build":
            last = [m["last_affected"] for _, m in hits if m and m.get("last_affected")]
            ev.remediation = {"action": "rebuild-or-upgrade-upstream", "component": comp["name"], "path": comp["path"],
                              "to": fix or (f"> {last[0]}" if last else None),
                              "note": "distribution updates will not fix this binary"}
        return ev

    def _eval_ecosystem(self, comp, vid: str, rows: list) -> Evaluation:
        ev = Evaluation(vid, NOT_AFFECTED, "ecosystem", rule=f"{comp['ecosystem']} advisory range")
        if not comp["version"]:
            ev.verdict, ev.confidence = UNKNOWN, "low"
            return ev
        hits = []
        for r in rows:
            inside, ok, m = self._range_hits(r["scheme"], comp["version"], r)
            ev.evidence.append(self._row_evidence(r, m, "affected" if inside else "not affected"))
            if inside:
                hits.append((r, m, ok))
        if hits:
            ev.verdict = AFFECTED if all(ok for _, _, ok in hits) else POSSIBLY
            if all(m and m.get("all_versions") for _, m, _ in hits):
                # only a row with no version constraint at all (an old CPE re-keyed to an extension): weakest match
                ev.verdict, ev.confidence, ev.weak_evidence = POSSIBLY, "low", "unbounded"
                ev.notes.append("range is unbounded: the advisory gives no affected version, so every version matches")
            fixes = [m.get("fixed") for _, m, _ in hits if m and m.get("fixed")]
            ev.fix_version = fixes[0] if fixes else None
            ev.remediation = {"action": "upgrade-dependency", "package": comp["name"], "to": ev.fix_version,
                              "path": comp["path"]}
        ev.checks.append({"check": "installed version", "result": comp["version"], "evidence": comp["path"] or ""})
        return ev

    def _eval_exposure(self, comp, vid: str, rows: list) -> Evaluation:
        """A service that answers without authentication (noauth.py): the collector's check is the evidence."""
        from .. import noauth
        extra = loads(comp["extra"], {}) or {}
        state = comp["version"] or "unknown"
        why = noauth.why_text(extra.get("why") or [])
        ev = Evaluation(vid, NOT_AFFECTED, "exposure", "high", rule="authentication check")
        if not rows:
            return ev
        if state == "off":
            ev.verdict = AFFECTED
        elif state == "unknown":
            ev.verdict, ev.confidence = POSSIBLY, "low"
            ev.notes.append("whether it is open could not be read: counted as possibly open")
        ev.checks.append({"check": "published file" if comp["name"].startswith("webroot-") else "authentication",
                          "result": state, "evidence": why or "-"})
        fix = (loads(rows[0]["meta"], {}) or {}).get("fix") if "meta" in rows[0].keys() else None
        if ev.verdict != NOT_AFFECTED:
            webroot = (noauth.services().get(comp["name"]) or {}).get("where") == "webroot"
            ev.remediation = {"action": "remove-file" if webroot else "configure", "component": comp["name"],
                              "path": comp["path"], "note": fix or "turn authentication on"}
        return ev

    def _subsystem_gate(self, ctx: HostContext, comp, vid: str, ev: Evaluation) -> None:
        """A flaw in a subsystem that did not exist in the running kernel's base version is weak evidence.

        Distro data (e.g. per-release 'affected, no fix' kernel entries) is not gated on the running kernel's
        feature set.  The verdict is kept; the finding is marked so policy can cap it, with the reason shown.
        """
        if ev.verdict not in (AFFECTED, POSSIBLY) or comp["pkg_type"] == "rpm" or ctx.pkg == "rpm":
            return
        extra = loads(comp["extra"], {}) or {}
        m = re.match(r"(\d+)\.(\d+)", extra.get("uname_r") or comp["version"] or "")
        v = self.vuln(vid)
        if not m or v is None or not v["summary"]:
            return
        running = (int(m.group(1)), int(m.group(2)))
        from ..exposure import kernel_fix_prefix
        # the fix's subsystem path when the description has one; a passing mention elsewhere must not cap a flaw
        text = kernel_fix_prefix(v["summary"]) or v["summary"]
        for sub in KERNEL_SUBSYSTEMS:
            intro = tuple(int(x) for x in sub["introduced"].split("."))
            if running < intro and any(p.search(text) for p in sub["_re"]):
                ev.weak_evidence = ev.weak_evidence or "subsystem-absent"
                ev.notes.append(f"the description names {sub['name']}, introduced in Linux {sub['introduced']}; the "
                                f"running kernel is based on {running[0]}.{running[1]} and does not contain it")
                ev.checks.append({"check": "kernel subsystem present", "result": "absent",
                                  "evidence": f"{sub['name']} >= {sub['introduced']}, running {running[0]}.{running[1]}"})
                return

    def _module_gate(self, ctx: HostContext, vid: str, ev: Evaluation) -> None:
        """A kernel flaw in a protocol module the host cannot load (blocked or absent) is weak evidence."""
        if ev.verdict not in (AFFECTED, POSSIBLY) or ev.weak_evidence:
            return
        v = self.vuln(vid)
        if v is None or not v["summary"]:
            return
        from ..exposure import kernel_fix_prefix
        prefix = kernel_fix_prefix(v["summary"])  # the fix's subsystem path, never a passing mention
        named = [m for m in AUTOLOAD_MODULES if prefix and any(p.search(prefix) for p in m["_re"])]
        states = {m["module"]: ctx.facts.get(f"kmod.{m['module']}") for m in named}
        if named and all(st in ("blocked", "absent") for st in states.values()):
            ev.weak_evidence = "module-not-loadable"
            desc = ", ".join(f"{k} {st}" for k, st in states.items())
            ev.notes.append(f"the description names the {'/'.join(states)} module, which this host cannot load "
                            f"({desc}): the flawed code is not reachable while that stays so")
            ev.checks.append({"check": "kernel module loadable", "result": "no", "evidence": desc})

    def _feature_gate(self, ctx: HostContext, comp, vid: str, ev: Evaluation) -> None:
        """A flaw only in optional modules none of which is enabled in the configuration is weak evidence."""
        if ev.verdict not in (AFFECTED, POSSIBLY) or ev.weak_evidence or not PRODUCT_FEATURES:
            return
        names = {(comp["name"] or "").lower(), (comp["source_name"] or "").lower(), (comp["upstream"] or "").lower()}
        for product, feats in PRODUCT_FEATURES.items():
            if product not in names and not any(n.startswith((product + "-", "lib" + product + "-mod-"))
                                                for n in names):
                continue
            enabled = ctx.facts.get(f"{product}.features")
            # conf_files: a collector that reads Debian's sites-enabled symlinks (older ones missed the server
            # blocks and reported nothing enabled); no files read, no claim
            try:
                files = int(ctx.facts.get(f"{product}.conf_files") or 0)
            except (TypeError, ValueError):
                files = 0
            if enabled is None or files <= 0:
                return  # not collected: no claim
            v = self.vuln(vid)
            if v is None or not v["summary"]:
                return
            named = [f for f, pats in feats.items() if any(p.search(v["summary"]) for p in pats)]
            on = set(str(enabled).split())
            if named and not on & set(named):
                where = ctx.facts.get(f"{product}.conf_dirs") or "?"
                ev.weak_evidence = "feature-off"
                ev.notes.append(f"the description names {product} {'/'.join(named)}, not enabled in its configuration "
                                f"({where}; enabled: {' '.join(sorted(on)) or 'none of the optional modules'}): "
                                "vulnerable only if it is turned on")
                ev.checks.append({"check": f"{product} feature enabled", "result": "no",
                                  "evidence": f"{'/'.join(named)} not in [{' '.join(sorted(on))}] ({where})"})
            return

    @staticmethod
    def _livepatch_note(ctx: HostContext, ev: Evaluation) -> None:
        """Kernel live patches are loaded (#44). Which CVEs they fix is not visible without the provider's tools,
        so the verdict stands; the reader is told it may already be fixed in memory."""
        lp = (loads(ctx.host["facts"], {}) or {}).get("livepatch")
        if lp and ev.verdict in (AFFECTED, POSSIBLY):
            ev.checks.append({"check": "kernel live patches", "result": "loaded", "evidence": str(lp)[:200]})
            ev.notes.append("kernel live patches are loaded on this host: this issue may already be fixed in memory; "
                            "check the live-patch provider's status before scheduling a reboot")

    def _kernel_notes(self, comp, ev: Evaluation) -> None:
        extra = loads(comp["extra"], {})
        ev.notes.append(f"running kernel: {extra.get('uname_r', '?')} (only the running kernel is exposed)")
        newest = extra.get("newest_installed")
        if extra.get("reboot_pending") and newest and ev.verdict in (AFFECTED, POSSIBLY) and ev.fix_version:
            scheme = {"deb": "dpkg", "rpm": "rpm", "apk": "apk"}.get(comp["pkg_type"] or "", "generic")
            if compare(scheme, newest["v"], ev.fix_version)[0] >= 0:
                ev.remediation = {"action": "reboot", "note": f"fixed kernel {newest['v']} is installed but not running"}
                ev.notes.append("REBOOT PENDING: installed kernel already contains the fix")

    # ------------------------------------------------------------------ keyword fallback for unanalyzed CVEs
    def unanalyzed_recent(self) -> list:
        """Recent vulnerabilities without any structured upstream applicability data (computed once per run)."""
        if getattr(self, "_unanalyzed", None) is None:
            from datetime import datetime, timedelta, timezone
            since = (datetime.now(timezone.utc) - timedelta(days=self.unanalyzed_days)).strftime("%Y-%m-%d")
            # only CVEs the general database has *seen* but not analysed; a CVE NVD has not delivered yet
            # (e.g. during the initial sync) is a feed gap, not evidence
            recent = self.db.q("SELECT v.id, v.summary FROM vulns v JOIN advisories a ON a.id = 'nvd:' || v.id"
                               " WHERE v.published >= ? AND v.summary IS NOT NULL AND a.withdrawn IS NULL", (since,))
            covered: set = set()
            ids = [r["id"] for r in recent]
            for i in range(0, len(ids), 500):
                chunk = ids[i:i + 500]
                ph = ",".join("?" * len(chunk))
                covered.update(r[0] for r in self.db.q(
                    f"SELECT DISTINCT av.vuln_id FROM advisory_vulns av WHERE av.vuln_id IN ({ph}) AND EXISTS ("
                    "SELECT 1 FROM affected a WHERE a.advisory_id=av.advisory_id AND a.kind IN ('upstream','cna'))", chunk))
            self._unanalyzed = [r for r in recent if r["id"] not in covered]
        return self._unanalyzed

    def keyword_candidates(self, comps: list, vuln_ids: Optional[set] = None) -> dict[tuple, list]:
        """Source builds named in descriptions of recent CVEs that have no upstream applicability data yet."""
        targets = {}
        for c in comps:
            if c["class"] not in ("source-build", "firmware"):
                continue
            ident = upstream_identity(c["upstream"] or c["name"])
            words = {w for w in [ident["upstream"], c["name"], *ident["cna"]] if w and len(w) >= 4}
            if words:
                alt = "|".join(re.escape(w) for w in sorted(words))
                # the product must be the *subject* of the flaw, not merely mentioned (e.g. as one of the
                # tools another product can be tricked into running):
                #   "... in|of|within|affecting <product> ..."  or  "<product> [version] <digit>" /
                #   "<product> before|through|prior to|up to|<|<= [version] <digit>"
                targets[c["id"]] = re.compile(
                    r"\b(?:in|of|within|affect(?:s|ing)?)\s+(?:the\s+)?(" + alt + r")\b"
                    r"|\b(" + alt + r")\s+(?:(?:before|through|prior\s+to|up\s+to|<=?|versions?)\s+)*v?\d", re.I)
        if not targets:
            return {}
        out: dict[tuple, list] = {}
        for v in self.unanalyzed_recent():
            if vuln_ids is not None and v["id"] not in vuln_ids:
                continue
            for cid, rx in targets.items():
                m = rx.search(v["summary"])
                if m:
                    out.setdefault((cid, v["id"]), []).append(
                        {"source": "description", "matched": m.group(0), "excerpt": v["summary"][:200]})
        return out
