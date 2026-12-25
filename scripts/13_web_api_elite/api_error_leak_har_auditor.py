#!/usr/bin/env python3
r"""Offline HAR HTTP error-body information-disclosure detector (strictly redacted!).

Scans `4xx`/`5xx` (and `200`) HAR response bodies for backend leakage signatures WITHOUT
ever printing raw response text:
- SQL error signatures (`SQLSTATE`, `psycopg2`, `ORA-\d{5}`, `MySQL`, `sqlite3.OperationalError`)
- Stack traces (`Traceback (most recent call last)`, `at .*\.(?:js|ts):\d+`, `NullPointerException`)
- Internal server filesystem paths (`/var/www/`, `/srv/`, `/home/`, `C:\\Users\\`)
- Framework debug screens (`Werkzeug Debugger`, `Django Version:`, `Whoops!`)

Usage example:
    python3 scripts/13_web_api_elite/api_error_leak_har_auditor.py --input session.har --format json

Limitations & false-positive notes:
- Offline capture scan only; never echoes matched response bodies or tokens.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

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

TOOL_NAME = "api_error_leak_har_auditor"
TOOL_VERSION = "0.1.0"
SIGS: list[tuple[str, str, re.Pattern[str], str]] = [
    ("ERR-SQL-LEAK", "high", re.compile(r"(?:SQLSTATE\[|psycopg2\.|ORA-\d{5}|sqlite3\.OperationalError|mysql_fetch|You have an error in your SQL syntax)", re.I), "Database error signature exposed in HTTP response"),
    ("ERR-STACKTRACE-LEAK", "medium", re.compile(r"(?:Traceback \(most recent call last\)|NullPointerException|\bat\s+[A-Za-z0-9_$.]+\s*\([^)]+\.(?:js|ts|java):\d+:\d+\))"), "Application stack trace exposed in HTTP response"),
    ("ERR-INTERNAL-PATH-LEAK", "low", re.compile(r"(?:/var/www/|/srv/app/|/home/[a-z0-9_-]+/|C:\\Users\\)"), "Internal server filesystem path exposed in HTTP response"),
    ("ERR-DEBUG-PAGE-LEAK", "high", re.compile(r"(?:Werkzeug Debugger|You're seeing this error because you have.*DEBUG = True|Whoops! There was an error)", re.I), "Framework debug page exposed in HTTP response"),
]


def audit_har(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    entries = (data.get("log") or {}).get("entries")
    if not isinstance(entries, list):
        raise ValueError("Invalid HAR JSON: missing log.entries.")
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for e in entries:
        if not isinstance(e, dict):
            continue
        url = str((e.get("request") or {}).get("url") or "")
        p = urlparse(url)
        loc = f"{p.hostname}{p.path}"
        status = int((e.get("response") or {}).get("status") or 0)
        body = str((((e.get("response") or {}).get("content")) or {}).get("text") or "")
        if not body:
            continue
        for rule_id, sev, pat, title in SIGS:
            if (rule_id, loc) not in seen and pat.search(body):
                seen.add((rule_id, loc))
                findings.append(Finding(rule_id, f"{title} (HTTP {status})", sev, "verified", loc, "Verbose error details reveal internal schema, paths, or runtime versions (body redacted).", "Return generic correlation-ID errors to clients and log full traces server-side.", "CWE-209", "high", evidence={"status": status, "body_redacted": True}))
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-har", target, started, utc_now_iso(), findings, {"entries_scanned": len(entries), "body_redacted": True}, ["Never outputs raw HTTP response bodies or tokens."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Detect redacted SQL/stack-trace/path leaks in HAR HTTP responses.")
    parser.add_argument("--input", required=True, help="HAR JSON file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("HAR file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = audit_har(json.loads(path.read_text(encoding="utf-8")), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid HAR file: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
