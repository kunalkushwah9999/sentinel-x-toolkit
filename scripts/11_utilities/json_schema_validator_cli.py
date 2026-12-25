#!/usr/bin/env python3
"""Validate JSON config/report files against local JSON Schemas offline.

Uses `jsonschema` when installed (blocking external `$ref` fetches!), with a built-in stdlib
structural fallback (`type`, `required`, `properties`, `additionalProperties`, `enum`) so it
remains usable even with zero optional dependencies.

Usage example:
    python3 scripts/11_utilities/json_schema_validator_cli.py \
        --input report.json --schema report.schema.json --format json --fail-on-findings

Limitations & false-positive notes:
- Never fetches remote `$ref` URLs from the network.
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

TOOL_NAME = "json_schema_validator_cli"
TOOL_VERSION = "0.1.0"

TYPE_MAP = {
    "object": dict,
    "array": list,
    "string": str,
    "integer": int,
    "number": (int, float),
    "boolean": bool,
    "null": type(None),
}


def _fallback_validate(doc: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    errs: list[str] = []
    expected_t = schema.get("type")
    if isinstance(expected_t, str) and expected_t in TYPE_MAP:
        py_t = TYPE_MAP[expected_t]
        if expected_t in {"integer", "number"} and isinstance(doc, bool):
            errs.append(f"{path}: expected {expected_t}, got boolean")
            return errs
        if not isinstance(doc, py_t):
            errs.append(f"{path}: expected {expected_t}, got {type(doc).__name__}")
            return errs
    if "enum" in schema and doc not in schema["enum"]:
        errs.append(f"{path}: value not in allowed enum")
    if isinstance(doc, dict):
        for req in schema.get("required") or []:
            if req not in doc:
                errs.append(f"{path}: missing required key '{req}'")
        props = schema.get("properties") or {}
        if schema.get("additionalProperties") is False:
            for k in doc:
                if k not in props:
                    errs.append(f"{path}.{k}: additional property not allowed")
        for k, sub_s in props.items():
            if k in doc and isinstance(sub_s, dict):
                errs.extend(_fallback_validate(doc[k], sub_s, f"{path}.{k}"))
    if isinstance(doc, list) and isinstance(schema.get("items"), dict):
        for idx, item in enumerate(doc):
            errs.extend(_fallback_validate(item, schema["items"], f"{path}[{idx}]"))
    return errs


def validate_doc(doc: Any, schema: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    errors_list: list[str] = []
    engine = "stdlib-fallback"
    try:
        import jsonschema

        cls = jsonschema.validators.validator_for(schema)
        cls.check_schema(schema)
        validator = cls(schema)
        engine = "jsonschema"
        for err in sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path)):
            loc = "$" + "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in err.absolute_path)
            errors_list.append(f"{loc}: {err.message}")
    except ImportError:
        errors_list = _fallback_validate(doc, schema)

    findings = [
        Finding("SCHEMA-VALIDATION-ERROR", msg[:120], "medium", "verified", target, msg, "Fix JSON document to conform to schema.", "CWE-20", "high")
        for msg in errors_list[:100]
    ]
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"engine": engine, "error_count": len(errors_list), "valid": len(errors_list) == 0},
        limitations=["Never resolves remote external $ref schemas."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate JSON files against a local JSON Schema offline.")
    parser.add_argument("--input", required=True, help="JSON file to validate.")
    parser.add_argument("--schema", required=True, help="Local JSON Schema file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    ip, sp = Path(args.input), Path(args.schema)
    if not ip.is_file() or not sp.is_file():
        logger.error("Both --input and --schema must exist.")
        return EXIT_INPUT_ERROR
    try:
        doc = json.loads(ip.read_text(encoding="utf-8"))
        schema = json.loads(sp.read_text(encoding="utf-8"))
        if not isinstance(schema, dict):
            raise ValueError("Schema root must be a JSON object.")
        report = validate_doc(doc, schema, str(ip))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid JSON/Schema: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
