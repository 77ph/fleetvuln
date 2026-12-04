"""Builds the OpenAPI 3.1 document from the route table (R-API-5)."""
from __future__ import annotations

import re

from .. import __version__

ERROR = {"type": "object", "properties": {"error": {"type": "object", "properties": {
    "code": {"type": "string"}, "message": {"type": "string"}, "details": {}}, "required": ["code", "message"]}}}

SCHEMAS = {
    "Error": ERROR,
    "Rationale": {"type": "object", "required": ["checks", "conclusion"], "properties": {
        "checks": {"type": "array", "items": {"type": "object", "required": ["check", "result"], "properties": {
            "check": {"type": "string"}, "result": {"type": "string"}, "evidence": {"type": "string"}}}},
        "conclusion": {"type": "string"}}},
    "Explanation": {"type": "object", "properties": {
        "verdict": {"enum": ["affected", "possibly-affected", "not-affected", "unknown"]},
        "strategy": {"type": "string"}, "confidence": {"enum": ["high", "medium", "low"]}, "rule": {"type": "string"},
        "checks": {"type": "array"}, "evidence": {"type": "array"}, "notes": {"type": "array"},
        "basis_verdict": {"type": "string"}, "component": {"type": "object"}}},
    "Finding": {"type": "object", "properties": {
        "id": {"type": "integer"}, "host_id": {"type": "string"}, "component_key": {"type": "string"},
        "vuln_id": {"type": "string"},
        "verdict": {"enum": ["affected", "possibly-affected", "not-affected", "unknown"]},
        "state": {"enum": ["new", "triaged", "action-decided", "mitigated", "remediated", "closed", "accepted-risk", "deferred"]},
        "applicability": {"enum": ["applicable", "not-applicable", None]},
        "priority": {"enum": ["P1", "P2", "P3", "P4", "below-threshold"]},
        "severity": {"type": "string"}, "effective_severity": {"type": "string"},
        "explanation": {"$ref": "#/components/schemas/Explanation"}, "rationale": {"$ref": "#/components/schemas/Rationale"},
        "fix_version": {"type": ["string", "null"]}, "remediation": {"type": ["object", "null"]},
        "mitigations": {"type": "array", "items": {"type": "integer"}}, "miss": {"type": "boolean"},
        "review_at": {"type": ["string", "null"]}, "seq": {"type": "integer"}}},
    "Page": {"type": "object", "properties": {"items": {"type": "array"}, "count": {"type": "integer"},
                                              "next_cursor": {"type": ["string", "null"]}, "seq": {"type": "integer"}}},
}


def build(routes: list[dict]) -> dict:
    paths: dict = {}
    for r in routes:
        p = paths.setdefault(r["pattern"], {})
        params = [{"name": n, "in": "path", "required": True, "schema": {"type": "string"}}
                  for n in re.findall(r"\{(\w+)\}", r["pattern"])]
        for n, desc in (r.get("params") or {}).items():
            params.append({"name": n, "in": "query", "required": False, "description": desc, "schema": {"type": "string"}})
        if r["method"] == "GET" and "items" in (r["fn"].__doc__ or "") or r["pattern"] in (
                "/api/v1/hosts", "/api/v1/findings", "/api/v1/vulns", "/api/v1/audit", "/api/v1/mitigations",
                "/api/v1/escalations", "/api/v1/hosts/{host_id}/components"):
            params += [{"name": "limit", "in": "query", "schema": {"type": "integer", "maximum": 1000}},
                       {"name": "cursor", "in": "query", "schema": {"type": "string"}}]
        op = {"summary": r["summary"], "operationId": r["fn"].__name__.replace("h_", "", 1),
              "parameters": params,
              "responses": {"200": {"description": "OK"}, "4XX": {"description": "error",
                                                                 "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}}}}
        if r["scope"]:
            op["security"] = [{"bearer": [r["scope"]]}]
            op["x-required-scope"] = r["scope"]
        if r.get("body"):
            props = {k: {"description": v} for k, v in r["body"].items() if k != "_"}
            if "rationale" in props:
                props["rationale"] = {"$ref": "#/components/schemas/Rationale"}
            content = {"application/json": {"schema": {"type": "object", "properties": props}}}
            if "_" in r["body"]:
                content = {"application/json": {"schema": {"description": r["body"]["_"]}},
                           "text/plain": {"schema": {"type": "string", "description": r["body"]["_"]}}}
            op["requestBody"] = {"content": content}
        if r["method"] in ("POST", "PUT", "DELETE"):
            op["parameters"].append({"name": "Idempotency-Key", "in": "header", "required": False,
                                     "schema": {"type": "string"}, "description": "replay-safe writes"})
        if r["pattern"].startswith("/api/v1/findings") and r["method"] == "GET" and "{" not in r["pattern"]:
            op["responses"]["200"]["content"] = {"application/json": {"schema": {"allOf": [
                {"$ref": "#/components/schemas/Page"},
                {"properties": {"items": {"items": {"$ref": "#/components/schemas/Finding"}}}}]}}}
        p[r["method"].lower()] = op
    return {
        "openapi": "3.1.0",
        "info": {"title": "fleetvuln API", "version": __version__,
                 "description": "CVE monitoring and triage for heterogeneous Linux fleets. Machine-first: "
                                "every capability is here; the web UI is optional oversight. "
                                "Typical agent cycle: POST /cycles {wait:true} -> GET /briefing -> "
                                "triage/transition findings -> raise escalations per policy."},
        "servers": [{"url": "/"}],
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer",
                                                      "description": "scopes: read, inventory, agent, admin"}},
                       "schemas": SCHEMAS},
        "paths": paths,
    }
