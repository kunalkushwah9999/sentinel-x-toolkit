#!/usr/bin/env python3
"""Audit OpenAPI 3.x / Swagger 2.0 write-operation request bodies for mass-assignment risks (API3:2023).

Resolves local `#/components/schemas/...` and `#/definitions/...` `$ref`s safely
with cycle protection. Flags:
- Writable privileged/immutable fields (`role`, `roles`, `is_admin`, `permissions`,
  `balance`, `owner_id`, `tenant_id`, `verified`, `password_hash`, `created_at`)
  not marked `readOnly: true` on `POST`/`PUT`/`PATCH` request bodies.
- `additionalProperties: true` on write request schemas.

Usage example:
    python3 scripts/04_api_openapi/openapi_mass_assignment_checker.py --spec openapi.json --format json

Limitations & false-positive notes:
- Admin-only management endpoints may legitimately accept `role` or `permissions`
  when properly protected by RBAC.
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

TOOL_NAME = "openapi_mass_assignment_checker"
TOOL_VERSION = "0.1.0"
WRITE_METHODS = {"post", "put", "patch"}
PRIVILEGED_PROP_RE = re.compile(
    r"^(?:is_?admin|admin|role|roles|privilege|privileges|permission|permissions|scope|scopes|balance|credits?|price|discount|owner_?id|user_?id|tenant_?id|org_?id|verified|is_?verified|email_?verified|active|password_?hash|created_?at|updated_?at|subscription_?tier|plan)$",
    re.IGNORECASE,
)


def _resolve_ref(doc: dict[str, Any], ref: str) -> dict[str, Any] | None:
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


def _inspect_schema(
    doc: dict[str, Any],
    schema: Any,
    visited: set[str],
    prefix: str = "",
) -> tuple[list[str], list[str]]:
    """Return (writable_privileged_fields, open_additional_props_paths)."""
    priv_hits: list[str] = []
    open_props: list[str] = []
    if not isinstance(schema, dict):
        return priv_hits, open_props

    if "$ref" in schema:
        ref = str(schema["$ref"])
        if ref in visited:
            return priv_hits, open_props
        resolved = _resolve_ref(doc, ref)
        if not resolved:
            return priv_hits, open_props
        return _inspect_schema(doc, resolved, visited | {ref}, prefix)

    if schema.get("additionalProperties") is True:
        open_props.append(prefix or "<root>")

    props = schema.get("properties")
    if isinstance(props, dict):
        for prop_name, prop_sch in props.items():
            full = f"{prefix}.{prop_name}" if prefix else str(prop_name)
            is_read_only = isinstance(prop_sch, dict) and prop_sch.get("readOnly") is True
            if PRIVILEGED_PROP_RE.match(str(prop_name)) and not is_read_only:
                priv_hits.append(full)
            p2, o2 = _inspect_schema(doc, prop_sch, visited, full)
            priv_hits.extend(p2)
            open_props.extend(o2)

    if "items" in schema:
        p2, o2 = _inspect_schema(doc, schema["items"], visited, f"{prefix}[]")
        priv_hits.extend(p2)
        open_props.extend(o2)

    for comb in ("allOf", "oneOf", "anyOf"):
        if isinstance(schema.get(comb), list):
            for sub in schema[comb]:
                p2, o2 = _inspect_schema(doc, sub, visited, prefix)
                priv_hits.extend(p2)
                open_props.extend(o2)

    return priv_hits, open_props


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


def audit_mass_assignment(spec: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    ops_checked = 0

    for path_key, path_item in (spec.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        is_admin_path = "/admin" in path_key.lower() or "/internal" in path_key.lower()
        for method, op in path_item.items():
            verb = method.lower()
            if verb not in WRITE_METHODS or not isinstance(op, dict):
                continue
            op_label = f"{verb.upper()} {path_key}"
            schemas: list[Any] = []
            # OpenAPI 3.x
            rb = op.get("requestBody")
            if isinstance(rb, dict):
                if "$ref" in rb:
                    rb = _resolve_ref(spec, str(rb["$ref"])) or {}
                for media in (rb.get("content") or {}).values():
                    if isinstance(media, dict) and "schema" in media:
                        schemas.append(media["schema"])
            # Swagger 2.0
            for p in op.get("parameters") or []:
                if isinstance(p, dict) and p.get("in") == "body" and "schema" in p:
                    schemas.append(p["schema"])

            if not schemas:
                continue
            ops_checked += 1
            for sch in schemas:
                priv_fields, open_paths = _inspect_schema(spec, sch, set())
                for pf in sorted(set(priv_fields)):
                    findings.append(
                        Finding(
                            rule_id="API-MASS-ASSIGN-PRIV-FIELD",
                            title=f"Writable sensitive/privileged field '{pf}' in {op_label}",
                            severity="low" if is_admin_path else "medium",
                            status="potential",
                            target=op_label,
                            description=f"Request schema allows client-supplied `{pf}` without `readOnly: true` (OWASP API3:2023).",
                            remediation="Exclude server-controlled properties from write DTOs or mark them `readOnly: true` and enforce allowlists in code.",
                            cwe="CWE-915",
                            confidence="medium",
                            false_positive_notes="Admin-only routes may legitimately mutate roles/plan fields with strict RBAC.",
                        )
                    )
                for op_path in sorted(set(open_paths)):
                    findings.append(
                        Finding(
                            rule_id="API-MASS-ASSIGN-OPEN-SCHEMA",
                            title=f"Request schema permits arbitrary additionalProperties at '{op_path}'",
                            severity="medium",
                            status="potential",
                            target=op_label,
                            description="Open request objects risk accepting unintended model properties.",
                            remediation="Set `additionalProperties: false` on request DTO schemas.",
                            cwe="CWE-915",
                            confidence="high",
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
        metadata={"write_operations_checked": ops_checked},
        limitations=[
            "Resolves local `#/` JSON pointer refs only; does not inspect server-side DTO binding code.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check OpenAPI write request bodies for mass-assignment risks.")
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
        report = audit_mass_assignment(load_spec(path), str(path))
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
