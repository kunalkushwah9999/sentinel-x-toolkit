#!/usr/bin/env python3
"""Map OpenAPI 3.x / Swagger 2.0 BOLA (API1:2023) object-ID review surface offline.

Resolves local `#/components/parameters/...` and `#/parameters/...` references,
identifies path and query parameters resembling object identifiers, checks whether
schemas declare integer/predictable vs UUID formats, flags multi-tenant nested ID
chains (`/orgs/{orgId}/docs/{docId}`), and notes whether operations declare auth.

Usage example:
    python3 scripts/04_api_openapi/openapi_bola_surface_mapper.py --spec openapi.json --format json

Limitations & false-positive notes:
- Static specification mapping only; identifies endpoints needing authorized
  two-account ownership-boundary verification — does NOT prove BOLA exists.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_RUNTIME_ERROR,
    Finding,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)

TOOL_NAME = "openapi_bola_surface_mapper"
TOOL_VERSION = "0.1.0"
HTTP_METHODS = {"get", "post", "put", "patch", "delete"}
ID_PARAM_RE = re.compile(r"(?:^|_)(?:id|uuid|guid|account_?id|user_?id|org_?id|tenant_?id|order_?id|doc_?id|file_?id|invoice_?id|customer_?id)$|Id$", re.IGNORECASE)


def _resolve_local_ref(doc: dict[str, Any], ref: str) -> dict[str, Any] | None:
    if not ref.startswith("#/"):
        return None
    cur: Any = doc
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur if isinstance(cur, dict) else None


def load_spec(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        import yaml

        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict) or ("openapi" not in data and "swagger" not in data):
        raise ValueError("Document must be an OpenAPI/Swagger JSON/YAML object.")
    return data


def map_bola_surface(spec: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    surface: list[dict[str, Any]] = []
    global_sec = spec.get("security")

    for path_key, path_item in (spec.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        path_level_params = path_item.get("parameters") or []
        for method, op in path_item.items():
            verb = method.lower()
            if verb not in HTTP_METHODS or not isinstance(op, dict):
                continue
            raw_params = [*path_level_params, *(op.get("parameters") or [])]
            id_params: list[dict[str, Any]] = []
            for p in raw_params:
                if not isinstance(p, dict):
                    continue
                if "$ref" in p:
                    resolved = _resolve_local_ref(spec, str(p["$ref"]))
                    if not resolved:
                        continue
                    p = resolved
                p_name = str(p.get("name", ""))
                p_in = str(p.get("in", ""))
                if p_in not in {"path", "query"}:
                    continue
                if p_in == "path" or ID_PARAM_RE.search(p_name):
                    sch = p.get("schema") if isinstance(p.get("schema"), dict) else p
                    p_type = str(sch.get("type", "unknown")).lower()
                    p_fmt = str(sch.get("format", "")).lower()
                    predictable = p_type == "integer"
                    id_params.append(
                        {"name": p_name, "in": p_in, "type": p_type, "format": p_fmt or None, "predictable_integer": predictable}
                    )

            if not id_params:
                continue
            op_label = f"{verb.upper()} {path_key}"
            has_auth = bool(op.get("security", global_sec))
            nested_ids = len([x for x in id_params if x["in"] == "path"]) >= 2
            any_int = any(x["predictable_integer"] for x in id_params)

            surface.append(
                {
                    "operation": op_label,
                    "has_declared_auth": has_auth,
                    "nested_object_ids": nested_ids,
                    "has_integer_id": any_int,
                    "id_parameters": id_params,
                }
            )

            if not has_auth:
                findings.append(
                    Finding(
                        rule_id="BOLA-UNAUTH-OBJECT-OP",
                        title=f"Object-ID operation lacks declared auth: {op_label}",
                        severity="high",
                        status="potential",
                        target=op_label,
                        description=f"Operation accepts object ID(s) {[p['name'] for p in id_params]} without declared `security`.",
                        remediation="Require authentication and enforce per-object ownership/tenant checks server-side.",
                        cwe="CWE-639",
                        confidence="medium",
                        false_positive_notes="Public catalog/resource endpoints may intentionally allow unauthenticated reads.",
                    )
                )
            elif any_int or nested_ids or verb in {"put", "patch", "delete"}:
                sev = "medium" if (any_int and verb in {"put", "patch", "delete"}) else "low"
                reasons = []
                if any_int:
                    reasons.append("integer/sequential-looking ID")
                if nested_ids:
                    reasons.append("nested multi-object path hierarchy")
                if verb in {"put", "patch", "delete"}:
                    reasons.append("state-changing method")
                findings.append(
                    Finding(
                        rule_id="BOLA-REVIEW-CANDIDATE",
                        title=f"High-priority BOLA ownership review candidate: {op_label}",
                        severity=sev,
                        status="potential",
                        target=op_label,
                        description=f"Flagged for authorized dual-account ownership check ({', '.join(reasons)}).",
                        remediation="Verify server enforces caller-to-object ownership (and tenant binding across all nested IDs); consider opaque UUIDv4 IDs as defense-in-depth.",
                        cwe="CWE-639",
                        confidence="low",
                        evidence={"id_parameters": id_params},
                        false_positive_notes="Candidate mapping only; does not confirm missing authorization.",
                    )
                )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "candidate_operation_count": len(surface),
            "integer_id_operations": sum(1 for s in surface if s["has_integer_id"]),
            "nested_id_operations": sum(1 for s in surface if s["nested_object_ids"]),
            "surface": surface,
        },
        limitations=[
            "Does not resolve external `$ref` files or perform live runtime authorization tests.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Map OpenAPI object-ID / BOLA review surface offline.")
    parser.add_argument("--spec", required=True, help="Path to OpenAPI JSON/YAML spec.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.spec)
    if not path.is_file():
        logger.error("Spec file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        report = map_bola_surface(load_spec(path), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, ImportError, json.JSONDecodeError) as exc:
        logger.error("Invalid OpenAPI spec: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
