#!/usr/bin/env python3
"""Offline multi-host HTTP security-header posture matrix & drift comparator.

Ingests one or more HAR JSON files or header-map JSON files (`{"https://app.example.test": {"Strict-Transport-Security": ...}}`)
and builds a unified per-host matrix across 8 core headers (`strict-transport-security`,
`content-security-policy`, `x-content-type-options`, `x-frame-options`, `referrer-policy`,
`permissions-policy`, `cross-origin-opener-policy`, `cache-control`), highlighting missing
headers and cross-subdomain policy drift!

Usage example:
    python3 scripts/13_web_api_elite/http_security_txt_and_headers_matrix.py --input headers_matrix.json --format json

Limitations & false-positive notes:
- Offline capture aggregation only; never sends HTTP requests.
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

TOOL_NAME = "http_security_txt_and_headers_matrix"
TOOL_VERSION = "0.1.0"
CORE_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cache-control",
)


def _extract_hosts(data: Any) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    if isinstance(data, dict) and isinstance((data.get("log") or {}).get("entries"), list):
        for e in data["log"]["entries"]:
            if not isinstance(e, dict):
                continue
            url = str((e.get("request") or {}).get("url") or "")
            host = (urlparse(url).hostname or "").lower()
            if not host:
                continue
            hmap = out.setdefault(host, {})
            for h in (e.get("response") or {}).get("headers") or []:
                if isinstance(h, dict):
                    hn = str(h.get("name") or "").lower()
                    if hn in CORE_HEADERS or hn in {"server", "x-powered-by"}:
                        hmap[hn] = str(h.get("value") or "")
        return out
    if isinstance(data, dict):
        for k, v in data.items():
            if isinstance(v, dict):
                host = (urlparse(k).hostname or k).lower()
                out[host] = {str(hk).lower(): str(hv) for hk, hv in v.items()}
        return out
    raise ValueError("Unsupported header matrix or HAR JSON structure.")


def build_matrix(paths: list[Path]) -> ToolReport:
    started = utc_now_iso()
    merged: dict[str, dict[str, str]] = {}
    for p in paths:
        for host, hdrs in _extract_hosts(json.loads(p.read_text(encoding="utf-8"))).items():
            merged.setdefault(host, {}).update(hdrs)

    matrix: dict[str, dict[str, bool]] = {}
    findings: list[Finding] = []
    for host, hdrs in sorted(merged.items()):
        matrix[host] = {h: (h in hdrs) for h in CORE_HEADERS}
        missing = [h for h in ("strict-transport-security", "content-security-policy", "x-content-type-options") if h not in hdrs]
        if missing:
            findings.append(Finding("HDR-MATRIX-MISSING-CORE", f"Host '{host}' missing core header(s): {missing}", "medium", "verified", host, "Missing baseline security headers weakens browser defense-in-depth.", "Deploy missing security headers consistently at edge/proxy or app layer.", "CWE-693", "high", evidence={"missing": missing}))
        for leak in ("server", "x-powered-by"):
            if leak in hdrs and any(ch.isdigit() for ch in hdrs[leak]):
                findings.append(Finding("HDR-MATRIX-VERSION-LEAK", f"Host '{host}' exposes versioned '{leak}' header", "info", "verified", host, "Detailed server/framework version strings aid targeted fingerprinting.", f"Suppress or strip `{leak}` header version details.", "CWE-200", "high"))

    # Detect cross-host header coverage drift
    if len(matrix) >= 2:
        for h in CORE_HEADERS:
            present_on = [host for host, flags in matrix.items() if flags[h]]
            absent_on = [host for host, flags in matrix.items() if not flags[h]]
            if present_on and absent_on:
                findings.append(Finding("HDR-MATRIX-CROSS-HOST-DRIFT", f"Inconsistent '{h}' coverage across hosts (set on {len(present_on)}, missing on {len(absent_on)})", "low", "verified", ", ".join(absent_on[:5]), "Subdomain header drift leaves weaker apps exposed compared to hardened siblings.", f"Standardize `{h}` policy across all production origins.", "CWE-693", "high", evidence={"present_on": present_on, "absent_on": absent_on}))

    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-header-matrix", f"{len(paths)} capture(s)", started, utc_now_iso(), findings, {"hosts": sorted(merged), "matrix": matrix}, ["Offline aggregation only; zero HTTP requests sent."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build a multi-host HTTP security-header posture matrix offline.")
    parser.add_argument("--input", nargs="+", required=True, help="One or more HAR or host-headers JSON files.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    paths = [Path(p) for p in args.input]
    if not all(p.is_file() for p in paths):
        logger.error("One or more input files were not found.")
        return EXIT_INPUT_ERROR
    try:
        report = build_matrix(paths)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid JSON input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
