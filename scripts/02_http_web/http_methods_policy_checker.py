#!/usr/bin/env python3
"""Audit captured HTTP `Allow` and `Access-Control-Allow-Methods` headers offline.

Flags risky or legacy HTTP methods (`TRACE`, `TRACK`, `DEBUG`, `CONNECT`, `PROPFIND`,
`PROPPATCH`, `MKCOL`, `COPY`, `MOVE`, `LOCK`, `UNLOCK`, wildcard `*`, and
state-changing `PUT`/`DELETE`/`PATCH` on read-oriented endpoints).

Usage example:
    python3 scripts/02_http_web/http_methods_policy_checker.py --input headers.json --format json

Limitations & false-positive notes:
- RESTful APIs legitimately permit `PUT`/`DELETE`/`PATCH` when protected by
  authentication and authorization; `TRACE`/`TRACK`/`DEBUG` are rarely needed.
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

TOOL_NAME = "http_methods_policy_checker"
TOOL_VERSION = "0.1.0"
RISKY_LEGACY = {"TRACE", "TRACK", "DEBUG", "CONNECT"}
WEBDAV_METHODS = {"PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK"}
WRITE_METHODS = {"PUT", "DELETE", "PATCH"}


def audit_methods(records: list[dict[str, Any]], target_label: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    for idx, rec in enumerate(records, 1):
        if not isinstance(rec, dict):
            raise ValueError(f"Record #{idx} must be a JSON object.")
        url = str(rec.get("url", f"record-{idx}"))
        hdrs = {str(k).lower(): str(v) for k, v in (rec.get("response_headers") or rec.get("headers") or {}).items()}
        for h_key in ("allow", "access-control-allow-methods"):
            raw = hdrs.get(h_key, "")
            if not raw:
                continue
            methods = {m.strip().upper() for m in raw.split(",") if m.strip()}
            if "*" in methods:
                findings.append(Finding("HTTP-METHOD-WILDCARD", f"Wildcard '*' in {h_key}", "medium", "verified", url, f"Header `{h_key}: {raw}` allows arbitrary methods.", "Explicitly enumerate only required HTTP verbs.", "CWE-749", "high"))
            legacy = sorted(methods & RISKY_LEGACY)
            if legacy:
                findings.append(Finding("HTTP-METHOD-LEGACY", f"Legacy/diagnostic method(s) advertised in {h_key}: {legacy}", "medium", "verified", url, "Methods such as TRACE/TRACK/DEBUG widen cross-site tracing and diagnostic exposure.", "Disable legacy HTTP methods at web server / load balancer.", "CWE-749", "high"))
            dav = sorted(methods & WEBDAV_METHODS)
            if dav:
                findings.append(Finding("HTTP-METHOD-WEBDAV", f"WebDAV method(s) advertised in {h_key}: {dav}", "medium", "potential", url, "Unneeded WebDAV verbs increase attack surface.", "Disable WebDAV unless explicitly required.", "CWE-749", "medium"))
            writes = sorted(methods & WRITE_METHODS)
            if writes and not rec.get("is_api", True):
                findings.append(Finding("HTTP-METHOD-WRITE-ON-STATIC", f"State-changing method(s) {writes} advertised on non-API target", "low", "potential", url, "Confirm write verbs require authentication and authorization.", "Restrict static endpoints to GET/HEAD/OPTIONS.", "CWE-749", "medium"))

    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="passive-offline", target=target_label, started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"records_analyzed": len(records)}, limitations=["Header advertisements do not guarantee every method is unauthenticated or enabled end-to-end."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit HTTP Allow and Access-Control-Allow-Methods headers offline.")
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
        report = audit_methods(records, str(path))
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
