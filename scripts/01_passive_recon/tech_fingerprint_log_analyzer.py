#!/usr/bin/env python3
"""Summarize technology/server banners from captured HTTP header logs offline.

Accepts:
- JSON object mapping endpoint/host -> headers dict
- JSON array of `{"url"|"host": ..., "headers": {...}}` objects
- JSONL lines with `headers` dicts
- Raw captured HTTP response header blocks (separated by blank lines)

Flags version-bearing `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`,
`X-Generator`, `Via`, `X-Runtime`, and `X-Drupal-Cache` banners plus legacy indicators.

Usage example:
    python3 scripts/01_passive_recon/tech_fingerprint_log_analyzer.py \
        --input headers.jsonl --format json

Limitations & false-positive notes:
- Banners can be spoofed or modified by CDNs/reverse proxies; verify actual backend stack.
- Version disclosure alone is low/informational severity unless matched to confirmed CVEs.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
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

TOOL_NAME = "tech_fingerprint_log_analyzer"
TOOL_VERSION = "0.1.0"

BANNER_HEADERS = {
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "via",
    "x-runtime",
    "x-drupal-cache",
    "x-backend-server",
    "x-envoy-upstream-service-time",
    "x-php-version",
}
VERSION_RE = re.compile(r"\b\d+\.\d+(?:\.\d+)?(?:[-_a-zA-Z0-9]+)?\b")
LEGACY_STACK_RE = re.compile(
    r"\b(?:php/[457]\.|php/8\.0|apache/2\.[02]\.|nginx/1\.(?:[0-9]|1[0-9])\b|openssl/1\.0|python/2\.|iis/[678]\.|asp\.net\s+[23]\.)",
    re.I,
)


def _parse_header_records(path: Path) -> list[tuple[str, dict[str, str]]]:
    text = path.read_text(encoding="utf-8", errors="ignore")
    suffix = path.suffix.lower()
    records: list[tuple[str, dict[str, str]]] = []

    if suffix == ".json":
        data = json.loads(text)
        if isinstance(data, dict):
            # Support single {headers: ...} or mapping endpoint -> {header: val}
            if "headers" in data and isinstance(data["headers"], dict):
                records.append((str(data.get("url") or data.get("host") or path.name), {str(k).lower(): str(v) for k, v in data["headers"].items()}))
            else:
                for ep, hdrs in data.items():
                    if isinstance(hdrs, dict):
                        records.append((str(ep), {str(k).lower(): str(v) for k, v in hdrs.items()}))
        elif isinstance(data, list):
            for idx, item in enumerate(data, 1):
                if isinstance(item, dict) and isinstance(item.get("headers"), dict):
                    ep = str(item.get("url") or item.get("host") or f"entry-{idx}")
                    records.append((ep, {str(k).lower(): str(v) for k, v in item["headers"].items()}))
        else:
            raise ValueError("JSON must be an object or array of header records.")
        return records

    if suffix == ".jsonl":
        for idx, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if not s:
                continue
            item = json.loads(s)
            if isinstance(item, dict):
                hdrs = item.get("headers") if isinstance(item.get("headers"), dict) else item
                ep = str(item.get("url") or item.get("host") or f"line-{idx}")
                records.append((ep, {str(k).lower(): str(v) for k, v in hdrs.items() if not isinstance(v, (dict, list))}))
        return records

    # Raw HTTP header blocks separated by blank lines
    blocks = re.split(r"\r?\n\r?\n", text.strip())
    for idx, blk in enumerate(blocks, 1):
        hdrs: dict[str, str] = {}
        label = f"block-{idx}"
        for line in blk.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                kl = k.strip().lower()
                if kl == "host":
                    label = v.strip()
                hdrs[kl] = v.strip()
        if hdrs:
            records.append((label, hdrs))
    return records


def analyze_logs(records: list[tuple[str, dict[str, str]]], target: str) -> ToolReport:
    started = utc_now_iso()
    banner_counts: dict[str, Counter[str]] = defaultdict(Counter)
    banner_endpoints: dict[tuple[str, str], set[str]] = defaultdict(set)
    findings: list[Finding] = []
    versioned_hits: list[dict[str, Any]] = []

    for ep, hdrs in records:
        for hk, hv in hdrs.items():
            if hk not in BANNER_HEADERS or not hv.strip():
                continue
            val = hv.strip()[:120]
            banner_counts[hk][val] += 1
            if len(banner_endpoints[(hk, val)]) < 10:
                banner_endpoints[(hk, val)].add(ep)

    for hk in sorted(banner_counts):
        for val, count in banner_counts[hk].most_common():
            eps = sorted(banner_endpoints[(hk, val)])
            has_ver = bool(VERSION_RE.search(val))
            is_legacy = bool(LEGACY_STACK_RE.search(val))
            if is_legacy:
                findings.append(
                    Finding(
                        rule_id="TECH-LEGACY-VERSION-BANNER",
                        title=f"Potentially outdated stack in '{hk}': {val}",
                        severity="medium",
                        status="potential",
                        target=eps[0],
                        description=f"Banner observed {count} time(s) suggests an older/EOL runtime version; cross-check patch level against vendor advisories.",
                        remediation="Upgrade to a supported runtime version and suppress detailed version banners at the edge proxy.",
                        cwe="CWE-200",
                        confidence="medium",
                        evidence={"header": hk, "value": val, "count": count, "sample_endpoints": eps},
                        false_positive_notes="Downstream distros may backport security fixes without changing the banner string.",
                    )
                )
            elif has_ver:
                versioned_hits.append({"header": hk, "value": val, "count": count})
                findings.append(
                    Finding(
                        rule_id="TECH-VERSION-DISCLOSURE",
                        title=f"Version-bearing header '{hk}' observed: {val}",
                        severity="low",
                        status="informational",
                        target=eps[0],
                        description=f"Header discloses specific software version information across {count} record(s).",
                        remediation="Configure reverse proxy/framework to omit version strings (e.g., server_tokens off, remove X-Powered-By).",
                        cwe="CWE-200",
                        confidence="high",
                        evidence={"header": hk, "value": val, "count": count, "sample_endpoints": eps},
                    )
                )
            elif hk in {"x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"}:
                findings.append(
                    Finding(
                        rule_id="TECH-FRAMEWORK-HEADER",
                        title=f"Technology header '{hk}' exposed: {val}",
                        severity="info",
                        status="informational",
                        target=eps[0],
                        description="Header advertises backend framework/CMS technology unnecessarily.",
                        remediation="Strip X-Powered-By/X-Generator headers at the application or proxy layer.",
                        cwe="CWE-200",
                        confidence="high",
                        evidence={"header": hk, "value": val, "count": count},
                    )
                )

    summary_map = {hk: dict(cnt.most_common(20)) for hk, cnt in sorted(banner_counts.items())}
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "records_analyzed": len(records),
            "banner_headers_seen": len(banner_counts),
            "banners": summary_map,
            "versioned_banners": len(versioned_hits),
        },
        limitations=["Offline log analysis only; spoofed/CDN banners can misrepresent origin software versions."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Summarize Server/X-Powered-By technology banners from captured logs.")
    parser.add_argument("--input", required=True, help="JSON, JSONL, or raw HTTP header capture file.")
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
        records = _parse_header_records(path)
        report = analyze_logs(records, str(path))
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
