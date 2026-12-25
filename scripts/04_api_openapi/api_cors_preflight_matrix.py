#!/usr/bin/env python3
"""Build a per-route CORS preflight matrix from captured OPTIONS responses or HAR exports.

Flags:
- `Access-Control-Allow-Origin: *` combined with `Access-Control-Allow-Credentials: true`
- Reflected untrusted `Origin` header (`ACAO == request Origin`) with credentials enabled
- `Access-Control-Allow-Origin: null`
- Wildcard `*` inside `Access-Control-Allow-Methods` or `Access-Control-Allow-Headers`
- Missing `Vary: Origin` when returning dynamic/non-wildcard `ACAO` (cache-poisoning risk!)
- Excessive `Access-Control-Max-Age` (> 86400s)

Usage example:
    python3 scripts/04_api_openapi/api_cors_preflight_matrix.py --input options.har --format json

Limitations & false-positive notes:
- Analyzes captured OPTIONS responses only; confirm whether non-allowlisted origins are rejected.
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

TOOL_NAME = "api_cors_preflight_matrix"
TOOL_VERSION = "0.1.0"


def _load_records(data: Any) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if isinstance(data, dict) and isinstance((data.get("log") or {}).get("entries"), list):
        for e in data["log"]["entries"]:
            if not isinstance(e, dict):
                continue
            req = e.get("request") or {}
            if str(req.get("method", "")).upper() != "OPTIONS":
                continue
            req_h = {str(h.get("name", "")).lower(): str(h.get("value", "")) for h in (req.get("headers") or []) if isinstance(h, dict)}
            res_h = {str(h.get("name", "")).lower(): str(h.get("value", "")) for h in ((e.get("response") or {}).get("headers") or []) if isinstance(h, dict)}
            records.append({"url": str(req.get("url", "unknown")).split("?", 1)[0], "origin": req_h.get("origin", ""), "headers": res_h})
    elif isinstance(data, list):
        for idx, item in enumerate(data, 1):
            if isinstance(item, dict):
                res_h = {str(k).lower(): str(v) for k, v in (item.get("headers") or item.get("response_headers") or {}).items()}
                records.append({"url": str(item.get("url") or f"route-{idx}").split("?", 1)[0], "origin": str(item.get("origin") or item.get("request_origin") or ""), "headers": res_h})
    else:
        raise ValueError("Input JSON must be a HAR object or list of preflight records.")
    return records


def build_matrix(records: list[dict[str, Any]], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    matrix: list[dict[str, Any]] = []

    for rec in records:
        url = rec["url"]
        req_origin = rec["origin"].strip()
        h = rec["headers"]
        acao = h.get("access-control-allow-origin", "").strip()
        acac = h.get("access-control-allow-credentials", "").strip().lower() == "true"
        acam = h.get("access-control-allow-methods", "").strip()
        acah = h.get("access-control-allow-headers", "").strip()
        vary = h.get("vary", "").lower()
        max_age = h.get("access-control-max-age", "").strip()

        matrix.append({"url": url, "request_origin": req_origin, "acao": acao, "acac": acac, "acam": acam, "acah": acah, "vary_origin": "origin" in vary})
        if acao == "null":
            findings.append(Finding("CORS-MAT-NULL-ORIGIN", f"Preflight allows 'null' origin on {url}", "high" if acac else "medium", "verified", url, "Sandboxed iframes and file:// contexts emit Origin: null.", "Remove 'null' from Access-Control-Allow-Origin allowlists.", "CWE-942", "high"))
        if acao == "*" and acac:
            findings.append(Finding("CORS-MAT-WILDCARD-CREDS", f"ACAO '*' combined with ACAC: true on {url}", "high", "verified", url, "Invalid/dangerous wildcard + credentials combination.", "Echo only explicitly allowlisted HTTPS origins when credentials are enabled.", "CWE-942", "high"))
        elif req_origin and acao == req_origin and acac:
            findings.append(Finding("CORS-MAT-REFLECTED-CREDS", f"Request Origin reflected with credentials on {url}", "medium", "potential", url, "Verify whether server strictly allowlists the reflected Origin or mirrors arbitrary origins.", "Check server code/config against an exact-match origin allowlist.", "CWE-942", "medium", evidence={"origin": req_origin}))
        if acao and acao != "*" and "origin" not in vary:
            findings.append(Finding("CORS-MAT-MISSING-VARY-ORIGIN", f"Non-wildcard ACAO missing 'Vary: Origin' on {url}", "low", "verified", url, "Missing Vary: Origin can cause shared caches to serve cross-origin headers to wrong origins.", "Include `Vary: Origin` on CORS responses.", "CWE-525", "high"))
        if "*" in [x.strip() for x in acam.split(",") if x.strip()]:
            findings.append(Finding("CORS-MAT-WILDCARD-METHODS", f"Wildcard Access-Control-Allow-Methods on {url}", "low", "verified", url, "Allow only required HTTP verbs in preflight responses.", "List explicit methods (e.g., GET, POST).", "CWE-942", "high"))
        if "*" in [x.strip() for x in acah.split(",") if x.strip()]:
            findings.append(Finding("CORS-MAT-WILDCARD-HEADERS", f"Wildcard Access-Control-Allow-Headers on {url}", "low", "verified", url, "Restrict allowed headers explicitly (note '*' excludes Authorization in browsers).", "Enumerate exact required header names.", "CWE-942", "high"))
        if max_age.isdigit() and int(max_age) > 86400:
            findings.append(Finding("CORS-MAT-LONG-MAX-AGE", f"CORS preflight max-age ({max_age}s) exceeds 24h on {url}", "info", "informational", url, "Long preflight caching delays propagation of revoked CORS rules.", "Use <= 86400s (or 600s for frequently updated policies).", "CWE-524", "high"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"preflight_routes": len(matrix), "matrix": matrix},
        limitations=["Captures only OPTIONS entries present in input file; never sends live preflight requests."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build per-route CORS preflight matrix from captured OPTIONS responses.")
    parser.add_argument("--input", required=True, help="HAR file or JSON array of OPTIONS records.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = build_matrix(_load_records(json.loads(path.read_text(encoding="utf-8"))), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
