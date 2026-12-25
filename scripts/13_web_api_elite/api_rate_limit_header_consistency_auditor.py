#!/usr/bin/env python3
"""Offline HAR auditor for rate-limit header hygiene on sensitive endpoints (API4:2023).

Checks captured responses (zero active flooding or probing!):
- Flags sensitive routes (`/login`, `/signup`, `/otp`, `/reset`, `/forgot`, `/token`, `/coupon`, `/checkout`)
  lacking standard rate-limit headers (`RateLimit-Limit`, `X-RateLimit-Limit`, `RateLimit-Remaining`, `Retry-After`)
- Flags `429 Too Many Requests` responses omitting `Retry-After`

Usage example:
    python3 scripts/13_web_api_elite/api_rate_limit_header_consistency_auditor.py --input session.har --format json

Limitations & false-positive notes:
- Some WAF/gateways enforce silent rate limits without returning rate-limit headers; confirm in staging.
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

TOOL_NAME = "api_rate_limit_header_consistency_auditor"
TOOL_VERSION = "0.1.0"
SENS_ROUTE_RE = re.compile(r"/(?:login|signin|signup|register|otp|mfa|reset|forgot|token|coupon|redeem|checkout)(?:/|$)", re.I)
RL_HDRS = {"ratelimit-limit", "x-ratelimit-limit", "ratelimit-remaining", "x-ratelimit-remaining", "ratelimit"}


def audit_har(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    entries = (data.get("log") or {}).get("entries")
    if not isinstance(entries, list):
        raise ValueError("Invalid HAR JSON: missing log.entries.")
    findings: list[Finding] = []
    seen: set[str] = set()
    for e in entries:
        req = e.get("request") or {}
        resp = e.get("response") or {}
        status = int(resp.get("status") or 0)
        p = urlparse(str(req.get("url") or ""))
        hdrs = {str(h.get("name") or "").lower() for h in (resp.get("headers") or []) if isinstance(h, dict)}
        loc = f"{p.hostname}{p.path}"
        if status == 429 and "retry-after" not in hdrs:
            findings.append(Finding("RL-429-MISSING-RETRY-AFTER", f"HTTP 429 on '{loc}' omits Retry-After header", "low", "verified", loc, "RFC 9110 recommends `Retry-After` on 429 responses.", "Emit `Retry-After` header with seconds until retry.", "CWE-770", "high"))
        if SENS_ROUTE_RE.search(p.path or "") and not (hdrs & RL_HDRS) and loc not in seen:
            seen.add(loc)
            findings.append(Finding("RL-SENSITIVE-NO-HEADERS", f"Sensitive endpoint '{loc}' returned no rate-limit headers", "medium", "potential", loc, "Verify silent or gateway-enforced rate limits protect this abuse-sensitive route (API4:2023).", "Confirm per-IP and per-account rate limits in gateway/app config (no flooding tests!).", "CWE-307", "low"))
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-har", target, started, utc_now_iso(), findings, {"entries_scanned": len(entries)}, ["Offline header review only; zero rate-limit flooding performed."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit HAR captures offline for rate-limit header hygiene.")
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
