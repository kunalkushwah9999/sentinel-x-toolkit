#!/usr/bin/env python3
"""Audit OpenAPI component & parameter schemas for missing strict input validation bounds.

Flags:
- `type: string` missing `maxLength`, `enum`, `pattern`, or `format` (date/uuid/email/etc.).
- `type: integer` / `number` missing `minimum`/`maximum`.
- `type: array` missing `maxItems`.
- `type: object` missing `additionalProperties: false` (or explicitly `true`).

Usage example:
    python3 scripts/04_api_openapi/openapi_schema_strictness_linter.py --spec openapi.json --format json

Limitations & false-positive notes:
- Intentionally free-form JSON maps (metadata dicts) may omit `additionalProperties: false`.
"""

from __future__ import annotations

import argparse
import json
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

TOOL_NAME = "openapi_schema_strictness_linter"
TOOL_VERSION = "0.1.0"
BOUNDED_FORMATS = {"uuid", "date", "date-time", "email", "ipv4", "ipv6", "uri", "hostname"}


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


def _check_schema(sch: Any, loc: str, findings: list[Finding]) -> None:
    if not isinstance(sch, dict) or "$ref" in sch:
        return
    if sch.get("readOnly") is True:
        return
    t = str(sch.get("type", "")).lower()
    if t == "string":
        fmt = str(sch.get("format", "")).lower()
        if not any(k in sch for k in ("maxLength", "enum", "pattern")) and fmt not in BOUNDED_FORMATS:
            findings.append(Finding("SCHEMA-STRING-UNBOUNDED", f"Unbounded string schema at '{loc}'", "low", "verified", loc, "String lacks `maxLength`, `pattern`, `enum`, or standard bounded `format`.", "Add `maxLength` (and `pattern`/`enum` where applicable) to reduce oversized payload and injection risk.", "CWE-20", "medium"))
    elif t in {"integer", "number"}:
        if "minimum" not in sch and "maximum" not in sch:
            findings.append(Finding("SCHEMA-NUMBER-UNBOUNDED", f"Unbounded numeric schema at '{loc}'", "info", "verified", loc, "Numeric field omits `minimum` and `maximum` bounds.", "Define realistic `minimum`/`maximum` limits (especially for pagination/quantities/amounts).", "CWE-20", "medium"))
    elif t == "array":
        if "maxItems" not in sch:
            findings.append(Finding("SCHEMA-ARRAY-UNBOUNDED", f"Unbounded array schema at '{loc}'", "low", "verified", loc, "Array omits `maxItems`, permitting oversized batch inputs (API4:2023).", "Add a reasonable `maxItems` limit.", "CWE-770", "high"))
        if "items" in sch:
            _check_schema(sch["items"], f"{loc}[]", findings)
    elif t == "object":
        if sch.get("additionalProperties") is not False and not sch.get("oneOf") and not sch.get("anyOf"):
            sev = "medium" if sch.get("additionalProperties") is True else "low"
            findings.append(Finding("SCHEMA-OBJECT-ADDITIONAL-PROPS", f"Object schema '{loc}' does not set additionalProperties: false", sev, "potential", loc, f"Observed `additionalProperties={sch.get('additionalProperties', '<omitted>')}`.", "Set `additionalProperties: false` on strict request DTOs.", "CWE-915", "medium"))
        for pname, psch in (sch.get("properties") or {}).items():
            _check_schema(psch, f"{loc}.{pname}", findings)


def audit_schemas(spec: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    comp_schemas = ((spec.get("components") or {}).get("schemas")) or spec.get("definitions") or {}
    for sname, sobj in sorted(comp_schemas.items()):
        _check_schema(sobj, f"schema:{sname}", findings)

    param_checked = 0
    for path_key, path_item in sorted((spec.get("paths") or {}).items()):
        if not isinstance(path_item, dict):
            continue
        for method, op in sorted(path_item.items()):
            if method.lower() not in {"get", "post", "put", "patch", "delete"} or not isinstance(op, dict):
                continue
            for p in op.get("parameters") or []:
                if isinstance(p, dict) and "schema" in p:
                    param_checked += 1
                    _check_schema(p["schema"], f"{method.upper()} {path_key} param:{p.get('name', '?')}", findings)

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"component_schemas_checked": len(comp_schemas), "inline_params_checked": param_checked},
        limitations=["Does not verify runtime validator enforcement matches OpenAPI schema bounds."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Lint OpenAPI schemas for missing validation bounds.")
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
        report = audit_schemas(load_spec(path), str(path))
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
