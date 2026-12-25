#!/usr/bin/env python3
"""Audit version-leaking HTTP response headers across multi-endpoint captures or HAR exports.

Highlights endpoints inconsistently stripping banners (e.g., proxy strips `Server` on `/`
but leaks `Server`/`X-Powered-By`/`X-Runtime`/`X-Debug-Token` on `/api/*` or error routes).

Privacy & safety guarantee:
- Only inspects response banner/metadata header names and values; never echoes cookies,
  Authorization headers, or bodies.

Usage example:
    python3 scripts/02_http_web/verbose_banner_auditor.py --input capture.har --format json

Limitations & false-positive notes:
- Some headers (e.g., `Via`, `X-Cache`) may be required internally for CDN diagnostics.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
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

TOOL_NAME = "verbose_banner_auditor"
TOOL_VERSION = "0.1.0"

LEAKY_HEADERS = {
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-php-version",
    "x-runtime",
    "x-version",
    "x-app-version",
    "x-backend-server",
    "x-served-by",
    "x-upstream",
    "x-debug-token",
    "x-debug-token-link",
    "x-sourcefiles",
    "via",
}
DEBUG_HEADERS = {"x-debug-token", "x-debug-token-link", "x-sourcefiles"}
VERSION_RE = re.compile(r"\b\d+\.\d+(?:\.\d+)?\b")
IP_RE = re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")


def _extract_endpoints(data: Any) -> list[tuple[str, dict[str, str]]]:
    items: list[tuple[str, dict[str, str]]] = []
    if isinstance(data, dict) and isinstance((data.get("log") or {}).get("entries"), list):
        for entry in data["log"]["entries"]:
            if not isinstance(entry, dict):
                continue
            url = str((entry.get("request") or {}).get("url", "unknown"))
            hdrs: dict[str, str] = {}
            for h in (entry.get("response") or {}).get("headers") or []:
                if isinstance(h, dict) and h.get("name"):
                    hdrs[str(h["name"]).lower()] = str(h.get("value", ""))
            items.append((url, hdrs))
    elif isinstance(data, dict):
        for ep, hdrs in data.items():
            if isinstance(hdrs, dict):
                items.append((str(ep), {str(k).lower(): str(v) for k, v in hdrs.items()}))
    elif isinstance(data, list):
        for idx, row in enumerate(data, 1):
            if isinstance(row, dict) and isinstance(row.get("headers"), dict):
                items.append((str(row.get("url") or row.get("endpoint") or f"ep-{idx}"), {str(k).lower(): str(v) for k, v in row["headers"].items()}))
    else:
        raise ValueError("Input JSON must be a HAR archive, endpoint-to-headers map, or list of records.")
    return items


def audit_banners(endpoints: list[tuple[str, dict[str, str]]], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    by_header: dict[str, list[dict[str, str]]] = defaultdict(list)
    seen_header_ep: set[str] = set()

    for ep, hdrs in endpoints:
        for hk, hv in hdrs.items():
            val = hv.strip()
            if not val:
                continue
            if hk in LEAKY_HEADERS:
                seen_header_ep.add(ep)
                by_header[hk].append({"endpoint": ep, "value": val[:120]})
                if hk in DEBUG_HEADERS:
                    findings.append(
                        Finding(
                            rule_id="BANNER-DEBUG-HEADER-LEAK",
                            title=f"Debug profiling header '{hk}' exposed",
                            severity="high",
                            status="verified",
                            target=ep,
                            description="Framework debug headers expose profiler tokens or local source paths in HTTP responses.",
                            remediation="Disable profiler/debug toolbar headers in non-local environments.",
                            cwe="CWE-215",
                            confidence="high",
                            evidence={"header": hk, "redacted": hk == "x-debug-token"},
                        )
                    )
                elif IP_RE.search(val):
                    findings.append(
                        Finding(
                            rule_id="BANNER-INTERNAL-IP-LEAK",
                            title=f"Header '{hk}' contains RFC1918 internal IP address",
                            severity="medium",
                            status="verified",
                            target=ep,
                            description="Response header appears to leak an internal private network IP address.",
                            remediation="Strip upstream/server identifying headers at the ingress proxy.",
                            cwe="CWE-200",
                            confidence="high",
                            evidence={"header": hk, "value": val[:120]},
                        )
                    )

    for hk in sorted(by_header):
        if hk in DEBUG_HEADERS:
            continue
        entries = by_header[hk]
        uniq_vals = sorted({e["value"] for e in entries})
        versioned = [v for v in uniq_vals if VERSION_RE.search(v)]
        affected_eps = sorted({e["endpoint"] for e in entries})
        inconsistent = len(affected_eps) < len(endpoints) and len(endpoints) > 1
        if versioned:
            findings.append(
                Finding(
                    rule_id="BANNER-VERSION-DISCLOSURE",
                    title=f"Header '{hk}' leaks version info on {len(affected_eps)}/{len(endpoints)} endpoint(s)",
                    severity="low",
                    status="verified",
                    target=affected_eps[0],
                    description=(
                        f"Versioned banner(s) observed: {', '.join(versioned[:5])}."
                        + (" Stripping appears inconsistent across endpoints." if inconsistent else "")
                    ),
                    remediation=f"Remove or sanitize '{hk}' globally at the edge proxy (including error pages and API routes).",
                    cwe="CWE-200",
                    confidence="high",
                    evidence={"header": hk, "values": versioned[:10], "affected_endpoints": affected_eps[:10], "inconsistent": inconsistent},
                )
            )
        elif hk in {"x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-backend-server", "x-upstream"}:
            findings.append(
                Finding(
                    rule_id="BANNER-STACK-EXPOSURE",
                    title=f"Header '{hk}' exposed on {len(affected_eps)}/{len(endpoints)} endpoint(s)",
                    severity="info",
                    status="verified",
                    target=affected_eps[0],
                    description=f"Redundant infrastructure/framework header exposes: {', '.join(uniq_vals[:5])}.",
                    remediation=f"Strip '{hk}' consistently across all routes.",
                    cwe="CWE-200",
                    confidence="high",
                    evidence={"header": hk, "values": uniq_vals[:10], "affected_endpoints": affected_eps[:10], "inconsistent": inconsistent},
                )
            )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "endpoints_inspected": len(endpoints),
            "endpoints_with_banners": len(seen_header_ep),
            "headers_flagged": sorted(by_header.keys()),
        },
        limitations=["Does not determine whether disclosed versions are actually vulnerable without matching advisories."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit version-leaking HTTP banners across multi-endpoint captures/HAR.")
    parser.add_argument("--input", required=True, help="HAR file or JSON capture of endpoint headers.")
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
        data = json.loads(path.read_text(encoding="utf-8"))
        endpoints = _extract_endpoints(data)
        report = audit_banners(endpoints, str(path))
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
