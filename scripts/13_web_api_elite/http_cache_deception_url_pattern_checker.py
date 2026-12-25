#!/usr/bin/env python3
"""Offline HAR checker for Web Cache Deception URL-normalization anomalies (CWE-525).

Flags authenticated HTTP 200 responses inside HAR exports that:
- Lack `Cache-Control: no-store` / `private` while carrying path normalization quirks
  (static-looking extensions `.css`/`.js`/`.png`/`.ico`/`.svg`, semicolon matrix params `;`,
  or encoded slash `%2f` / `%3b` in path)
- Emit CDN cache-hit headers (`X-Cache: HIT`, `CF-Cache-Status: HIT`) on authenticated endpoints!

Usage example:
    python3 scripts/13_web_api_elite/http_cache_deception_url_pattern_checker.py --input session.har --format json

Limitations & false-positive notes:
- Offline capture review only; confirm CDN cache rules safely in staging.
"""

from __future__ import annotations

import argparse
import json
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

TOOL_NAME = "http_cache_deception_url_pattern_checker"
TOOL_VERSION = "0.1.0"
STATIC_EXTS = (".css", ".js", ".png", ".jpg", ".gif", ".svg", ".ico", ".woff2")


def audit_har(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    entries = (data.get("log") or {}).get("entries")
    if not isinstance(entries, list):
        raise ValueError("Invalid HAR JSON: missing log.entries.")
    findings: list[Finding] = []
    for e in entries:
        if not isinstance(e, dict):
            continue
        req = e.get("request") or {}
        resp = e.get("response") or {}
        status = int(resp.get("status") or 0)
        if status != 200:
            continue
        url = str(req.get("url") or "")
        parsed = urlparse(url)
        path_l = (parsed.path or "/").lower()
        req_hdrs = {str(h.get("name") or "").lower(): str(h.get("value") or "") for h in (req.get("headers") or []) if isinstance(h, dict)}
        resp_hdrs = {str(h.get("name") or "").lower(): str(h.get("value") or "") for h in (resp.get("headers") or []) if isinstance(h, dict)}
        is_authed = bool(req_hdrs.get("authorization") or req_hdrs.get("cookie"))
        if not is_authed:
            continue
        cc = resp_hdrs.get("cache-control", "").lower()
        cache_hit = any("hit" in resp_hdrs.get(k, "").lower() for k in ("x-cache", "cf-cache-status", "x-vercel-cache"))
        deceptive_path = path_l.endswith(STATIC_EXTS) or any(tok in path_l for tok in (";", "%2f", "%3b", "%2e%2e"))
        if cache_hit:
            findings.append(Finding("WCD-AUTH-CACHE-HIT", f"Authenticated 200 response served from cache: {parsed.hostname}{parsed.path}", "high", "verified", f"{parsed.hostname}{parsed.path}", "A CDN/proxy cache-hit header appeared on a cookie/Authorization request (Web Cache Deception risk!).", "Bypass cache for authenticated requests and set `Cache-Control: no-store`.", "CWE-525", "high", evidence={"status": status}))
        elif deceptive_path and "no-store" not in cc and "private" not in cc:
            findings.append(Finding("WCD-DECEPTIVE-PATH-CACHEABLE", f"Authenticated path with static/delimiter quirk lacks no-store: {parsed.hostname}{parsed.path}", "medium", "potential", f"{parsed.hostname}{parsed.path}", "CDN rules keyed on extensions or delimiters can cache dynamic authenticated responses.", "Set `Cache-Control: no-store` and reject unexpected path suffixes/encoded delimiters.", "CWE-525", "medium"))
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-har", target, started, utc_now_iso(), findings, {"entries_scanned": len(entries), "values_redacted": True}, ["Offline HAR review only; raw cookies/headers/bodies are never emitted."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Analyze HAR captures offline for Web Cache Deception indicators.")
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
