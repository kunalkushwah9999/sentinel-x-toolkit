#!/usr/bin/env python3
"""Audit OpenAPI 4xx/5xx error response schemas for stack-trace or internal-field leaks.

Checks (resolving local `#/` `$ref`s safely with cycle detection):
- Error response properties exposing `stack`, `stackTrace`, `trace`, `exception`, `sql`,
  `query`, `rawError`, `internalMessage`, `filePath`, `lineNumber`, `debug`, `cause`
- Overly loose error schemas (`additionalProperties: true` or empty `{}` schema)
- Missing standardized error response documentation (`4xx`/`5xx`) on API operations

Usage example:
    python3 scripts/04_api_openapi/api_error_schema_auditor.py --spec openapi.json --format json

Limitations & false-positive notes:
- Schema inspection does not prove runtime error handlers actually emit or suppress internal fields.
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

TOOL_NAME = "api_error_schema_auditor"
TOOL_VERSION = "0.1.0"

LEAK_PROP_RE = re.compile(r"^(?:stack|stack_?trace|trace|exception|sql|sql_?query|raw_?error|internal_?(?:message|error|details)|file_?path|line_?number|debug|debug_?info|traceback)$", re.I)
HTTP_METHODS = {"get", "post", "put", "patch", "delete"}


def _resolve(doc: dict[str, Any], ref: str) -> dict[str, Any] | None:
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


def _walk_err_schema(doc: dict[str, Any], sch: Any, visited: set[str], prefix: str) -> tuple[list[str], bool]:
    leaks: list[str] = []
    loose = False
    if not isinstance(sch, dict):
        return leaks, loose
    if "$ref" in sch:
        ref = str(sch["$ref"])
        if ref in visited:
            return leaks, loose
        resolved = _resolve(doc, ref)
        return _walk_err_schema(doc, resolved, visited | {ref}, prefix) if resolved else (leaks, loose)
    if sch.get("additionalProperties") is True or (not sch.get("properties") and sch.get("type") in {None, "object"} and "oneOf" not in sch and "anyOf" not in sch and "allOf" not in sch):
        loose = True
    for k, v in (sch.get("properties") or {}).items():
        full = f"{prefix}.{k}" if prefix else str(k)
        if LEAK_PROP_RE.match(str(k)):
            leaks.append(full)
        l2, lo2 = _walk_err_schema(doc, v, visited, full)
        leaks.extend(l2)
        loose = loose or lo2
    for comb in ("allOf", "oneOf", "anyOf"):
        for sub in sch.get(comb) or []:
            l2, lo2 = _walk_err_schema(doc, sub, visited, prefix)
            leaks.extend(l2)
            loose = loose or lo2
    return leaks, loose


def load_spec(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        import yaml

        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict) or ("openapi" not in data and "swagger" not in data):
        raise ValueError("Document must be an OpenAPI/Swagger object.")
    return data


def audit_error_schemas(spec: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    err_responses = 0
    ops_without_err = 0

    for path_key, path_item in sorted((spec.get("paths") or {}).items()):
        if not isinstance(path_item, dict):
            continue
        for method, op in sorted(path_item.items()):
            ml = method.lower()
            if ml not in HTTP_METHODS or not isinstance(op, dict):
                continue
            op_label = f"{ml.upper()} {path_key}"
            responses = op.get("responses") or {}
            err_codes = [str(c) for c in responses if str(c).startswith(("4", "5")) or str(c) == "default"]
            if not err_codes:
                ops_without_err += 1
                continue
            for code in sorted(err_codes):
                resp = responses[code] if code in responses else responses.get(int(code)) if code.isdigit() else {}
                if not isinstance(resp, dict):
                    continue
                if "$ref" in resp:
                    resp = _resolve(spec, str(resp["$ref"])) or {}
                err_responses += 1
                schemas: list[Any] = []
                if "schema" in resp:
                    schemas.append(resp["schema"])
                for media in (resp.get("content") or {}).values():
                    if isinstance(media, dict) and "schema" in media:
                        schemas.append(media["schema"])
                for sch in schemas:
                    leaks, loose = _walk_err_schema(spec, sch, set(), "")
                    for prop in sorted(set(leaks)):
                        findings.append(Finding("API-ERR-INTERNAL-FIELD", f"Error schema ({code}) declares internal field '{prop}'", "high" if any(k in prop.lower() for k in ("stack", "sql", "traceback", "exception")) else "medium", "verified", op_label, "Exposing stack traces, SQL, or internal debug fields leaks implementation details (CWE-209).", "Use RFC 9457 Problem Details (`type`, `title`, `status`, `detail`, `instance`, correlation ID) without internals.", "CWE-209", "high", evidence={"status_code": code, "property": prop}))
                    if loose:
                        findings.append(Finding("API-ERR-LOOSE-SCHEMA", f"Error response ({code}) schema allows arbitrary fields", "low", "potential", op_label, "Loose error schemas (`additionalProperties: true` or empty object) hide accidental exception leaks.", "Define a strict error DTO with `additionalProperties: false`.", "CWE-209", "medium", evidence={"status_code": code}))

    if ops_without_err:
        findings.append(Finding("API-ERR-UNDOCUMENTED-OPS", f"{ops_without_err} operation(s) omit 4xx/5xx error definitions", "info", "informational", target, "Documenting error contracts helps standardize safe non-leaky responses.", "Reference shared RFC 9457 error components across endpoints.", "CWE-1059", "high", evidence={"count": ops_without_err}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"error_responses_checked": err_responses, "ops_without_error_docs": ops_without_err},
        limitations=["Resolves local `#/` refs only; runtime exception handlers must also be verified."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit OpenAPI error response schemas for internal leak fields.")
    parser.add_argument("--spec", required=True, help="Path to OpenAPI JSON/YAML spec.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.spec)
    if not path.is_file():
        logger.error("Spec file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = audit_error_schemas(load_spec(path), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, ImportError, json.JSONDecodeError) as exc:
        logger.error("Invalid OpenAPI spec: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
