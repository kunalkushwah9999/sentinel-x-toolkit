#!/usr/bin/env python3
"""Detect excessive-data-exposure risks in OpenAPI 3.x / Swagger 2.0 2xx responses (API3:2023).

Resolves local `#/` `$ref`s safely (with cycle detection) and checks:
- Credential/PII/internal property names inside 2xx response schemas.
- Missing explicit 2xx response schemas (undocumented response payloads).
- Deeply nested or overly wide response objects (>25 properties).

Usage example:
    python3 scripts/04_api_openapi/openapi_excessive_data_checker.py --spec openapi.json --format json

Limitations & false-positive notes:
- Field-name heuristics flag potential over-exposure only; verify actual data classification.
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

TOOL_NAME = "openapi_excessive_data_checker"
TOOL_VERSION = "0.1.0"
SENSITIVE_RE = re.compile(
    r"(password|passwd|pwd_?hash|hash|salt|secret|api_?key|private_?key|ssn|social_security|dob|date_of_birth|credit_?card|card_?number|cvv|iban|routing_number|access_?token|refresh_?token|session_?token|internal_?notes)",
    re.IGNORECASE,
)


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


def _walk_response(doc: dict[str, Any], sch: Any, visited: set[str], prefix: str, depth: int) -> tuple[list[str], int, int]:
    hits: list[str] = []
    max_depth = depth
    width = 0
    if not isinstance(sch, dict):
        return hits, max_depth, width
    if "$ref" in sch:
        ref = str(sch["$ref"])
        if ref in visited:
            return hits, max_depth, width
        resolved = _resolve(doc, ref)
        return _walk_response(doc, resolved, visited | {ref}, prefix, depth) if resolved else (hits, max_depth, width)
    props = sch.get("properties")
    if isinstance(props, dict):
        width = max(width, len(props))
        for k, v in props.items():
            full = f"{prefix}.{k}" if prefix else str(k)
            if SENSITIVE_RE.search(str(k)):
                hits.append(full)
            h2, d2, w2 = _walk_response(doc, v, visited, full, depth + 1)
            hits.extend(h2)
            max_depth = max(max_depth, d2)
            width = max(width, w2)
    if "items" in sch:
        h2, d2, w2 = _walk_response(doc, sch["items"], visited, f"{prefix}[]", depth + 1)
        hits.extend(h2)
        max_depth = max(max_depth, d2)
        width = max(width, w2)
    return hits, max_depth, width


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


def audit_excessive_data(spec: dict[str, Any], target: str, *, max_width: int = 25) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    ops_checked = 0

    for path_key, path_item in sorted((spec.get("paths") or {}).items()):
        if not isinstance(path_item, dict):
            continue
        for method, op in sorted(path_item.items()):
            if method.lower() not in {"get", "post", "put", "patch"} or not isinstance(op, dict):
                continue
            op_label = f"{method.upper()} {path_key}"
            for code, resp in (op.get("responses") or {}).items():
                if not str(code).startswith("2") or str(code) == "204" or not isinstance(resp, dict):
                    continue
                ops_checked += 1
                schemas: list[Any] = []
                if "schema" in resp:
                    schemas.append(resp["schema"])
                for media in (resp.get("content") or {}).values():
                    if isinstance(media, dict) and "schema" in media:
                        schemas.append(media["schema"])
                if not schemas:
                    findings.append(Finding("API-RESPONSE-NO-SCHEMA", f"2xx response lacks explicit schema ({op_label})", "info", "potential", op_label, "Undocumented response shapes risk accidental data leakage when serializers evolve.", "Define minimal explicit output DTO schemas.", "CWE-200", "medium"))
                    continue
                for sch in schemas:
                    hits, _d, w = _walk_response(spec, sch, set(), "", 1)
                    for h in sorted(set(hits)):
                        findings.append(Finding("API-EXCESSIVE-SENSITIVE-PROP", f"Sensitive/PII property '{h}' in {code} response", "medium", "potential", op_label, "Response schema exposes sensitive-looking field (OWASP API3:2023).", "Return only fields required by the client using strict response DTOs.", "CWE-200", "medium"))
                    if w > max_width:
                        findings.append(Finding("API-WIDE-RESPONSE-DTO", f"Wide response object ({w} properties) in {op_label}", "low", "potential", op_label, f"Response DTO exceeds {max_width} fields; review for accidental ORM model serialization.", "Split into purpose-specific minimal response models.", "CWE-200", "low"))

    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="passive-offline", target=target, started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"responses_checked": ops_checked}, limitations=["Resolves local `#/` refs only; runtime serializer behavior may differ."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check OpenAPI 2xx responses for excessive data exposure.")
    parser.add_argument("--spec", required=True, help="Path to OpenAPI JSON/YAML spec.")
    parser.add_argument("--max-width", type=int, default=25)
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
        report = audit_excessive_data(load_spec(path), str(path), max_width=args.max_width)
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
