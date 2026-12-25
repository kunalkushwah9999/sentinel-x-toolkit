#!/usr/bin/env python3
"""Audit OpenAPI collection GET endpoints for pagination parameters and `maximum` bounds (API4:2023).

Usage example:
    python3 scripts/04_api_openapi/openapi_pagination_bounds_checker.py --spec openapi.json --format json

Limitations & false-positive notes:
- Detects array-returning `GET` endpoints (including direct arrays or `{items/data/results: [...]}`).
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

TOOL_NAME = "openapi_pagination_bounds_checker"
TOOL_VERSION = "0.1.0"
PAGE_SIZE_NAMES = {"limit", "pagesize", "page_size", "per_page", "perpage", "top", "first", "size", "max_results"}


def _resolve(doc: dict[str, Any], ref: str) -> dict[str, Any] | None:
    if not ref.startswith("#/"):
        return None
    cur: Any = doc
    for part in ref[2:].split("/"):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur if isinstance(cur, dict) else None


def _returns_collection(doc: dict[str, Any], sch: Any) -> bool:
    if not isinstance(sch, dict):
        return False
    if "$ref" in sch:
        resolved = _resolve(doc, str(sch["$ref"]))
        return _returns_collection(doc, resolved) if resolved else False
    if sch.get("type") == "array":
        return True
    props = sch.get("properties") or {}
    if isinstance(props, dict):
        for k in ("items", "data", "results", "records"):
            sub = props.get(k)
            if isinstance(sub, dict) and sub.get("type") == "array":
                return True
    return False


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


def audit_pagination(spec: dict[str, Any], target: str, *, max_allowed_limit: int = 100) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    collection_ops = 0

    for path_key, path_item in sorted((spec.get("paths") or {}).items()):
        if not isinstance(path_item, dict) or not isinstance(path_item.get("get"), dict):
            continue
        op = path_item["get"]
        op_label = f"GET {path_key}"
        is_collection = False
        for code, resp in (op.get("responses") or {}).items():
            if not str(code).startswith("2") or not isinstance(resp, dict):
                continue
            for media in (resp.get("content") or {}).values():
                if isinstance(media, dict) and _returns_collection(spec, media.get("schema")):
                    is_collection = True
            if _returns_collection(spec, resp.get("schema")):
                is_collection = True
        if not is_collection:
            continue
        collection_ops += 1

        raw_params = [*(path_item.get("parameters") or []), *(op.get("parameters") or [])]
        page_param = None
        for p in raw_params:
            if not isinstance(p, dict):
                continue
            if "$ref" in p:
                p = _resolve(spec, str(p["$ref"])) or {}
            if str(p.get("in", "")).lower() == "query" and str(p.get("name", "")).lower() in PAGE_SIZE_NAMES:
                page_param = p
                break

        if page_param is None:
            findings.append(Finding("PAGE-MISSING-LIMIT-PARAM", f"Collection endpoint lacks pagination size parameter: {op_label}", "medium", "potential", op_label, "Unbounded list responses risk memory/bandwidth exhaustion (OWASP API4:2023).", "Add a bounded `limit`/`pageSize` query parameter (e.g., default 20, max 100).", "CWE-770", "medium"))
        else:
            sch = page_param.get("schema") if isinstance(page_param.get("schema"), dict) else page_param
            mx = sch.get("maximum")
            if mx is None:
                findings.append(Finding("PAGE-LIMIT-NO-MAXIMUM", f"Pagination parameter '{page_param.get('name')}' lacks maximum bound ({op_label})", "low", "verified", op_label, "Callers may pass arbitrarily large page sizes.", f"Set `maximum: {max_allowed_limit}` and enforce it server-side.", "CWE-770", "high"))
            elif isinstance(mx, (int, float)) and mx > max_allowed_limit:
                findings.append(Finding("PAGE-LIMIT-TOO-HIGH", f"Pagination maximum ({mx}) exceeds recommended cap ({max_allowed_limit}) in {op_label}", "low", "verified", op_label, "High page-size caps increase per-request resource cost.", f"Lower `maximum` to <= {max_allowed_limit}.", "CWE-770", "medium"))

    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="passive-offline", target=target, started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"collection_endpoints": collection_ops}, limitations=["Does not test server-side enforcement of default/max page sizes."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit OpenAPI collection endpoints for pagination bounds.")
    parser.add_argument("--spec", required=True, help="Path to OpenAPI JSON/YAML spec.")
    parser.add_argument("--max-limit", type=int, default=100)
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
        report = audit_pagination(load_spec(path), str(path), max_allowed_limit=args.max_limit)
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
