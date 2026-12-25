#!/usr/bin/env python3
"""Audit HTTP redirect chains offline for downgrades, loops, and cross-origin hops.

Input JSON format (list of hop objects):
    [{"url": "https://app.example.test/old", "status": 302, "location": "http://app.example.test/new"},
     {"url": "http://app.example.test/new", "status": 200}]

Usage example:
    python3 scripts/02_http_web/redirect_chain_auditor.py --input chain.json --format json

Limitations & false-positive notes:
- Offline analysis only; never follows redirects or expands scope to third-party targets.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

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

TOOL_NAME = "redirect_chain_auditor"
TOOL_VERSION = "0.1.0"
REDIRECT_CODES = {301, 302, 303, 307, 308}


def audit_chain(hops: list[dict[str, Any]], target: str, *, max_hops: int = 5) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    seen_urls: set[str] = set()
    initial_host = (urlparse(str(hops[0].get("url", ""))).hostname or "").lower() if hops else ""

    if len(hops) > max_hops:
        findings.append(Finding("REDIR-CHAIN-TOO-LONG", f"Redirect chain has {len(hops)} hops (threshold={max_hops})", "low", "verified", target, "Excessive redirects hurt performance and complicate header/cookie tracking.", "Collapse intermediate hops into a single direct redirect.", "CWE-601", "high"))

    for idx, hop in enumerate(hops, 1):
        if not isinstance(hop, dict):
            raise ValueError(f"Hop #{idx} must be a JSON object.")
        url = str(hop.get("url", ""))
        status = int(hop.get("status", 0))
        loc = str(hop.get("location", "")) if hop.get("location") else ""
        if url in seen_urls:
            findings.append(Finding("REDIR-LOOP-DETECTED", f"Redirect loop revisiting '{url}'", "medium", "verified", url, "Repeated URL in redirect chain creates an infinite redirect loop.", "Fix server rewrite/redirect rules.", "CWE-835", "high"))
        seen_urls.add(url)

        if status not in REDIRECT_CODES or not loc:
            continue
        resolved = urljoin(url, loc)
        p_src = urlparse(url)
        p_dst = urlparse(resolved)

        if p_src.scheme.lower() == "https" and p_dst.scheme.lower() == "http":
            findings.append(Finding("REDIR-HTTPS-DOWNGRADE", f"HTTPS -> HTTP downgrade redirect ({status})", "high", "verified", f"{url} -> {resolved}", "Downgrading HTTPS to plaintext HTTP exposes cookies, query tokens, and session traffic.", "Ensure redirect targets use `https://` exclusively.", "CWE-319", "high"))

        if loc.startswith("//"):
            findings.append(Finding("REDIR-PROTOCOL-RELATIVE", f"Protocol-relative Location header: '{loc}'", "low", "verified", url, "Protocol-relative redirects inherit client scheme and may confuse validation checks.", "Emit full absolute `https://` URLs.", "CWE-601", "high"))

        if p_dst.hostname and initial_host and p_dst.hostname.lower() != initial_host:
            findings.append(Finding("REDIR-CROSS-ORIGIN-HOP", f"Redirect exits initial host to '{p_dst.hostname}'", "info", "potential", f"{url} -> {resolved}", "Verify cross-origin destination is an intentionally trusted domain (never auto-followed).", "Confirm destination matches an explicit allowlist.", "CWE-601", "medium"))

        if status in {301, 308} and any(k in url.lower() for k in ("/login", "/oauth", "/callback", "/auth")):
            findings.append(Finding("REDIR-PERMANENT-ON-AUTH", f"Permanent redirect ({status}) used on auth endpoint", "low", "potential", url, "Browsers aggressively cache 301/308 redirects, complicating auth migrations and security fixes.", "Use 302/303/307 temporary redirects on auth routes.", "CWE-524", "medium"))

        if "\r" in loc or "\n" in loc:
            findings.append(Finding("REDIR-CRLF-IN-LOCATION", "CR/LF control characters observed in Location header", "critical", "verified", url, "Control characters in Location indicate potential HTTP response splitting.", "Reject CR/LF in all redirect URLs and header values.", "CWE-113", "high"))

    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="passive-offline", target=target, started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"hop_count": len(hops), "initial_host": initial_host}, limitations=["Offline redirect capture analysis only; zero network requests performed."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit captured HTTP redirect chains offline.")
    parser.add_argument("--input", required=True, help="JSON file containing ordered redirect hop objects.")
    parser.add_argument("--max-hops", type=int, default=5)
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
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise ValueError("Redirect chain JSON must be an array of hop objects.")
        report = audit_chain(data, str(path), max_hops=args.max_hops)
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
