"""CycloneDX SBOM -> inventory manifest (R-INV-5).

An SBOM made by Syft, Trivy or a build pipeline becomes the inventory of a host or an image.  fleetvuln scans
nothing itself: it reads the SBOM like any other untrusted manifest and adds correlation, triage and the briefing.

Mapping:
* ``pkg:deb``, ``pkg:rpm``, ``pkg:apk``        -> ``package`` (source package from Trivy properties or the purl
  ``upstream`` qualifier; rpm epoch from the ``epoch`` qualifier)
* language packages (pypi, npm, golang, maven, cargo, gem, nuget, composer, hex, pub) -> ``ecosystem`` with the
  OSV ecosystem name
* anything else with a CPE                      -> ``source-build`` with ``vendor:product``
* anything else                                 -> ``source-build`` without identity (reported as a coverage gap)
* the ``operating-system`` component (or the purl ``distro`` qualifier) sets the OS; a ``container`` subject
  marks the inventory as an image (no running kernel)

The result goes through ``inventory.validate_manifest`` like every other manifest.  Each SBOM subject has its own
origin (``sbom:<subject>``), so re-importing an SBOM replaces its earlier components and leaves the collector's and
other SBOMs' components alone.
"""
from __future__ import annotations

import re
from typing import Any, Optional
from urllib.parse import unquote

MAX_DEPTH = 16          # nested components
MAX_PURL = 2048

PURL_ECOSYSTEMS = {
    "pypi": "PyPI", "npm": "npm", "golang": "Go", "maven": "Maven", "cargo": "crates.io", "gem": "RubyGems",
    "nuget": "NuGet", "composer": "Packagist", "hex": "Hex", "pub": "Pub",
}
OS_PACKAGES = ("deb", "rpm", "apk")
SKIP_TYPES = {"operating-system", "file", "data", "device-driver", "machine-learning-model", "cryptographic-asset"}
_CPE23 = re.compile(r"^cpe:2\.3:[aho]:([^:]+):([^:]+):")
_CPE22 = re.compile(r"^cpe:/[aho]:([^:]+):([^:]+)")


class SBOMError(ValueError):
    pass


def is_cyclonedx(doc: Any) -> bool:
    return isinstance(doc, dict) and doc.get("bomFormat") == "CycloneDX"


def parse_purl(purl: str) -> Optional[dict]:
    """``pkg:type/namespace/name@version?qualifiers#subpath`` -> parts (percent-decoded), or None."""
    if not isinstance(purl, str) or not purl.startswith("pkg:") or len(purl) > MAX_PURL:
        return None
    rest = purl[4:].lstrip("/")
    rest, _, subpath = rest.partition("#")
    rest, _, qs = rest.partition("?")
    quals = {}
    for kv in qs.split("&") if qs else []:
        k, _, v = kv.partition("=")
        if k:
            quals[k.lower()] = unquote(v)
    if "@" in rest:
        rest, _, version = rest.rpartition("@")
        version = unquote(version)
    else:
        version = ""
    parts = [unquote(p) for p in rest.split("/") if p]
    if len(parts) < 2:
        return None
    return {"type": parts[0].lower(), "namespace": "/".join(parts[1:-1]), "name": parts[-1], "version": version,
            "qualifiers": quals, "subpath": unquote(subpath)}


def _props(c: dict) -> dict:
    out = {}
    for p in c.get("properties") or []:
        if isinstance(p, dict) and isinstance(p.get("name"), str) and isinstance(p.get("value"), str):
            out.setdefault(p["name"], p["value"])
    return out


def _cpe_identity(cpe: Any) -> str:
    if not isinstance(cpe, str):
        return ""
    m = _CPE23.match(cpe) or _CPE22.match(cpe)
    if not m or "*" in m.group(1) or "*" in m.group(2):
        return ""
    return f"{m.group(1)}:{m.group(2)}".replace("\\", "")


def _path(c: dict, props: dict) -> str:
    occ = ((c.get("evidence") or {}).get("occurrences") or []) if isinstance(c.get("evidence"), dict) else []
    if occ and isinstance(occ[0], dict) and isinstance(occ[0].get("location"), str):
        return occ[0]["location"]
    for k in ("syft:location:0:path", "aquasecurity:trivy:FilePath"):
        if props.get(k):
            return props[k]
    return ""


def _source(p: dict, props: dict, name: str, version: str) -> tuple[str, str]:
    """Source package (deb Source, rpm SRPM, apk origin): Trivy properties first, then the purl qualifier."""
    sn = props.get("aquasecurity:trivy:SrcName", "")
    if sn:
        sv = props.get("aquasecurity:trivy:SrcVersion", "")
        rel = props.get("aquasecurity:trivy:SrcRelease", "")
        ep = props.get("aquasecurity:trivy:SrcEpoch", "")
        if sv and rel:
            sv = f"{sv}-{rel}"
        if sv and ep and ep != "0" and ":" not in sv:
            sv = f"{ep}:{sv}"
        return sn, sv or version
    up = p["qualifiers"].get("upstream", "")
    if not up:
        return name, version
    if p["type"] == "rpm" and up.endswith(".rpm"):
        from .inventory import _parse_rpm_source
        sn, sv = _parse_rpm_source(up)
        return sn or name, sv or version
    sn, _, sv = up.partition("@")  # Syft: "openssl" or "linux-signed-amd64@6.1.119+1"
    return sn or name, sv or version


def _component(c: dict, tool: str) -> Optional[dict]:
    ctype = c.get("type") if isinstance(c.get("type"), str) else ""
    if ctype in SKIP_TYPES:
        return None
    name = c.get("name") if isinstance(c.get("name"), str) else ""
    version = c.get("version") if isinstance(c.get("version"), str) else ""
    props = _props(c)
    p = parse_purl(c.get("purl", ""))
    path = _path(c, props)
    cpe = _cpe_identity(c.get("cpe"))
    if p and p["type"] in OS_PACKAGES:
        ver = p["version"] or version
        ep = p["qualifiers"].get("epoch", "")
        if p["type"] == "rpm" and ep and ep != "0" and ":" not in ver:
            ver = f"{ep}:{ver}"
        sn, sv = _source(p, props, p["name"], ver)
        return {"class": "package", "pkg_type": p["type"], "name": p["name"], "version": ver,
                "arch": p["qualifiers"].get("arch", ""), "source_name": sn, "source_version": sv,
                "detection": f"SBOM ({tool}) {p['type']} package"}
    if p and p["type"] in PURL_ECOSYSTEMS:
        eco = PURL_ECOSYSTEMS[p["type"]]
        ns = p["namespace"]
        if p["type"] == "maven":
            pname = f"{ns.replace('/', '.')}:{p['name']}" if ns else p["name"]
        elif p["type"] in ("npm", "golang", "composer") and ns:
            pname = f"{ns}/{p['name']}"
        else:
            pname = p["name"]
        return {"class": "ecosystem", "ecosystem": eco, "name": pname, "version": p["version"] or version,
                "path": path, "detection": f"SBOM ({tool}) {p['type']} package"}
    if not name:
        return None
    comp = {"class": "source-build", "name": name, "version": version, "path": path,
            "detection": f"SBOM ({tool}) {ctype or 'component'}" + (f" {p['type']}" if p else "")}
    if cpe:
        comp["cpe"] = cpe
    return comp


def _walk(components: Any, limit: int):
    """Nested components, depth-first, without recursion; at most ``limit``."""
    stack = [(components, 0)]
    n = 0
    while stack:
        items, depth = stack.pop()
        if not isinstance(items, list) or depth > MAX_DEPTH:
            continue
        for c in items:
            if not isinstance(c, dict):
                continue
            n += 1
            if n > limit:
                raise SBOMError(f"SBOM has more than {limit} components")
            yield c
            if c.get("components"):
                stack.append((c["components"], depth + 1))


def _tool_name(meta: dict) -> str:
    tools = meta.get("tools")
    if isinstance(tools, dict):  # CycloneDX 1.5+: {"components": [...]}
        tools = tools.get("components")
    if isinstance(tools, list):
        for t in tools:
            if isinstance(t, dict) and isinstance(t.get("name"), str):
                return t["name"][:40]
    return "unknown tool"


def _os_from(doc_components: list, meta_component: dict) -> dict:
    for c in [meta_component] + doc_components:
        if isinstance(c, dict) and c.get("type") == "operating-system" and isinstance(c.get("name"), str):
            return {"id": c["name"].lower(), "version_id": c.get("version") or "",
                    "pretty": c.get("description") or "", "id_like": "", "codename": ""}
    return {}


def _os_from_distro(comps: list) -> dict:
    for c in comps:
        p = parse_purl(c.get("purl", "")) if isinstance(c, dict) else None
        d = p and p["qualifiers"].get("distro", "")
        if d:
            m = re.match(r"^([a-z][a-z0-9_.-]*?)-([0-9][0-9a-z.]*)$", d)
            if m:
                return {"id": m.group(1), "version_id": m.group(2), "pretty": "", "id_like": "", "codename": ""}
    return {}


def cyclonedx_to_manifest(doc: dict, max_components: int) -> dict:
    if not is_cyclonedx(doc):
        raise SBOMError("not a CycloneDX document (bomFormat)")
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    subject = meta.get("component") if isinstance(meta.get("component"), dict) else {}
    tool = _tool_name(meta)
    raw = list(_walk(doc.get("components") or [], max_components))
    comps, seen = [], {}
    for c in raw:
        comp = _component(c, tool)
        if comp is None:
            continue
        key = (comp["class"], comp.get("ecosystem", ""), comp.get("pkg_type", ""), comp["name"], comp.get("path", ""))
        if key in seen:
            if seen[key] == comp.get("version"):
                continue  # the same thing listed twice
            comp["path"] = f"{comp.get('path') or ''}#{comp.get('version') or ''}"  # two versions side by side
        seen[key] = comp.get("version")
        comps.append(comp)
    osi = _os_from(raw, subject) or _os_from_distro(raw)
    sname = subject.get("name") if isinstance(subject.get("name"), str) else ""
    sver = subject.get("version") if isinstance(subject.get("version"), str) else ""
    facts = {"sbom_tool": tool, "sbom_subject": f"{sname}:{sver}".strip(":")[:200],
             "sbom_spec": str(doc.get("specVersion", ""))[:10]}
    host: dict = {}
    if subject.get("type") == "container":
        facts["container"] = "1"
        host["kind"] = "image"  # a new host from an image SBOM is an image (push tokens cannot set this)
    origin = "sbom:" + (re.sub(r"[^A-Za-z0-9_.:/@-]", "_", sname)[:64] or "default")
    manifest: dict = {"host": host, "components": comps, "facts": facts, "origin": origin, "mode": "replace",
                      "warnings": []}
    if osi:
        manifest["os"] = osi
    else:
        manifest["warnings"].append("SBOM names no operating system: distro packages cannot be matched to "
                                    "distro advisories")
    return manifest
