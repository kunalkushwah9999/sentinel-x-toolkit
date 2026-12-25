#!/usr/bin/env python3
"""Inventory and categorize unique query parameters from URL lists offline.

Privacy & safety guarantee:
- Emits parameter names, occurrence counts, and review categories ONLY — raw
  parameter values are stripped so tokens/PII inside URLs are never leaked.
- Generates zero attack payloads and makes zero network requests.

Usage example:
    python3 scripts/01_passive_recon/url_parameter_inventory.py --input urls.txt --format json

Limitations & false-positive notes:
- Parameter category tags (`object_id`, `redirect_url`, `ssrf_url_hint`, `auth_token_hint`)
  prioritize manual authorized review and do not indicate confirmed bugs.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse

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

TOOL_NAME = "url_parameter_inventory"
TOOL_VERSION = "0.1.0"

CATEGORIES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("auth_token_hint", re.compile(r"(token|api_?key|secret|password|passwd|auth|session|sid|jwt|code)", re.IGNORECASE)),
    ("redirect_url", re.compile(r"^(?:next|redirect|redirect_?uri|redirect_?url|return|return_?to|goto|dest|destination|continue)$", re.IGNORECASE)),
    ("ssrf_url_hint", re.compile(r"(?:^|_)(?:url|uri|callback|webhook|endpoint|feed|proxy|fetch|host|domain)$", re.IGNORECASE)),
    ("file_path_hint", re.compile(r"(?:^|_)(?:file|filename|path|template|doc|download|include|dir|folder)$", re.IGNORECASE)),
    ("object_id", re.compile(r"(?:^|_)(?:id|uid|user_?id|account_?id|org_?id|order_?id|invoice_?id|doc_?id)$|Id$", re.IGNORECASE)),
    ("debug_flag", re.compile(r"^(?:debug|test|dev|admin|verbose|trace|preview)$", re.IGNORECASE)),
)


def classify_param(name: str) -> list[str]:
    return [label for label, pat in CATEGORIES if pat.search(name)]


def inventory_parameters(urls: list[str], target: str) -> ToolReport:
    started = utc_now_iso()
    params: dict[str, dict[str, Any]] = {}
    findings: list[Finding] = []
    urls_processed = 0

    for raw in urls:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parsed = urlparse(line)
        if not parsed.query:
            continue
        urls_processed += 1
        host_path = f"{parsed.hostname or ''}{parsed.path or '/'}"
        for k, _v in parse_qsl(parsed.query, keep_blank_values=True):
            info = params.setdefault(k, {"name": k, "count": 0, "categories": classify_param(k), "sample_endpoints": set()})
            info["count"] += 1
            if len(info["sample_endpoints"]) < 5:
                info["sample_endpoints"].add(host_path)

    out_list: list[dict[str, Any]] = []
    for name in sorted(params):
        item = params[name]
        cats = item["categories"]
        out_list.append({"name": name, "count": item["count"], "categories": cats, "sample_endpoints": sorted(item["sample_endpoints"])})
        if "auth_token_hint" in cats:
            findings.append(Finding("PARAM-SENSITIVE-IN-QUERY", f"Sensitive-looking parameter '{name}' observed in URL query string", "medium", "potential", name, "Secrets/tokens in URLs leak via access logs, browser history, and Referer headers (values redacted).", "Transmit credentials in HTTP headers or POST bodies instead.", "CWE-598", "medium"))
        elif "redirect_url" in cats:
            findings.append(Finding("PARAM-REDIRECT-REVIEW", f"Redirect-like query parameter '{name}' inventoried", "info", "potential", name, "Verify server enforces exact allowlist validation for redirect destinations.", "Restrict redirects to relative paths or an exact origin allowlist.", "CWE-601", "low"))
        elif "ssrf_url_hint" in cats:
            findings.append(Finding("PARAM-URL-FETCH-REVIEW", f"URL/callback parameter '{name}' inventoried", "info", "potential", name, "If the server fetches this URL, enforce egress allowlisting and private-IP blocking.", "Validate scheme/host against strict allowlists and block loopback/link-local/RFC1918 destinations.", "CWE-918", "low"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"urls_with_query": urls_processed, "unique_parameters": len(out_list), "parameters": out_list, "values_redacted": True},
        limitations=["Classifies parameter names only; query values are deliberately omitted."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Inventory and classify unique URL query parameters offline.")
    parser.add_argument("--input", required=True, help="File with one URL per line.")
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
        report = inventory_parameters(path.read_text(encoding="utf-8", errors="ignore").splitlines(), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
