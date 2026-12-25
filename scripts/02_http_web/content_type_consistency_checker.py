#!/usr/bin/env python3
"""Audit HTTP `Content-Type`, `charset`, `nosniff`, and body-MIME consistency offline.

Flags:
- Missing `Content-Type` header on non-empty responses.
- Missing `charset` on `text/html` / `text/plain` responses.
- Missing `X-Content-Type-Options: nosniff` on HTML/SVG/JS/JSON responses.
- JSON body served as `text/html` or `text/plain` (content-sniffing / XSS risk!).
- HTML-looking body served with a mismatched non-HTML MIME type.

Usage example:
    python3 scripts/02_http_web/content_type_consistency_checker.py --input responses.json --format json

Limitations & false-positive notes:
- Offline capture check only; body previews are never echoed.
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

TOOL_NAME = "content_type_consistency_checker"
TOOL_VERSION = "0.1.0"


def _looks_json(body: str) -> bool:
    s = body.strip()
    if not s or s[0] not in "{[":
        return False
    try:
        json.loads(s)
        return True
    except json.JSONDecodeError:
        return False


def audit_content_types(records: list[dict[str, Any]], target_label: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    for idx, rec in enumerate(records, 1):
        if not isinstance(rec, dict):
            raise ValueError(f"Record #{idx} must be a JSON object.")
        url = str(rec.get("url", f"record-{idx}"))
        hdrs = {str(k).lower(): str(v) for k, v in (rec.get("response_headers") or rec.get("headers") or {}).items()}
        body = str(rec.get("body", ""))
        status = int(rec.get("status", 200))
        if status in {204, 304}:
            continue
        ct = hdrs.get("content-type", "").strip().lower()
        xcto = hdrs.get("x-content-type-options", "").strip().lower()

        if not ct and body:
            findings.append(Finding("MIME-MISSING-CONTENT-TYPE", "Non-empty response omits Content-Type", "medium", "verified", url, "Missing `Content-Type` lets browsers sniff response MIME type.", "Set explicit `Content-Type` and `X-Content-Type-Options: nosniff`.", "CWE-436", "high"))
            continue
        mime = ct.split(";", 1)[0].strip()
        if mime in {"text/html", "text/plain"} and "charset=" not in ct:
            findings.append(Finding("MIME-MISSING-CHARSET", f"Response '{mime}' omits explicit charset", "low", "verified", url, "Missing charset allows legacy browser encoding guesses.", "Append `; charset=utf-8`.", "CWE-116", "high"))
        if mime in {"text/html", "image/svg+xml", "application/json", "application/javascript", "text/javascript"} and xcto != "nosniff":
            findings.append(Finding("MIME-MISSING-NOSNIFF", f"Missing X-Content-Type-Options: nosniff on '{mime}'", "low", "verified", url, "Without `nosniff`, browsers may reinterpret unexpected responses.", "Send `X-Content-Type-Options: nosniff`.", "CWE-16", "high"))
        if body:
            if mime in {"text/html", "text/plain"} and _looks_json(body):
                findings.append(Finding("MIME-JSON-AS-TEXT-OR-HTML", f"Valid JSON body served as '{mime}'", "medium", "verified", url, "Serving JSON API payloads as HTML risks reflected XSS if user strings are echoed.", "Serve JSON payloads strictly with `Content-Type: application/json; charset=utf-8`.", "CWE-79", "high"))
            elif mime == "application/json" and body.lstrip().lower().startswith(("<!doctype html", "<html")):
                findings.append(Finding("MIME-HTML-AS-JSON", "HTML body served with Content-Type: application/json", "low", "verified", url, "Likely indicates an error page or proxy fallback misconfiguration.", "Return structured JSON errors on API routes.", "CWE-436", "high"))

    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="passive-offline", target=target_label, started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"records_analyzed": len(records)}, limitations=["Does not test browser-specific quirks on binary downloads."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit HTTP Content-Type and MIME consistency offline.")
    parser.add_argument("--input", required=True, help="JSON file (object or array of captured responses).")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        records = [raw] if isinstance(raw, dict) else raw
        if not isinstance(records, list):
            raise ValueError("JSON must be an object or array of objects.")
        report = audit_content_types(records, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
