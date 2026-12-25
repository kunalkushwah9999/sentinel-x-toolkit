#!/usr/bin/env python3
"""Filter and summarize saved NIST NVD API v2 JSON feeds offline.

Supports CVSS metric extraction across `cvssMetricV40`, `cvssMetricV31`,
`cvssMetricV30`, and `cvssMetricV2`. Filters by:
- `--min-score` (float CVSS base score).
- `--severity` (repeatable: LOW/MEDIUM/HIGH/CRITICAL).
- `--cwe` (repeatable, e.g., `CWE-79`).
- `--keyword` (case-insensitive substring in English description).
- `--cpe-match` (substring match inside `configurations` CPE criteria).
- `--published-after` / `--published-before` (ISO dates `YYYY-MM-DD`).

Usage example:
    python3 scripts/10_intel_cwe_risk/nvd_json_feed_filter.py \
        --input nvd_response.json --min-score 7.0 --cwe CWE-89 --format json

Limitations & false-positive notes:
- Offline analysis of saved NVD API v2 JSON responses; sends zero network calls.
- CPE substring matching is coarse and does not evaluate version-range bounds.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_RUNTIME_ERROR,
    atomic_write_text,
    configure_logging,
    utc_now_iso,
)

TOOL_NAME = "nvd_json_feed_filter"
TOOL_VERSION = "0.1.0"


def _extract_cvss(metrics: dict[str, Any]) -> tuple[float | None, str, str]:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key)
        if isinstance(arr, list) and arr:
            first = arr[0]
            if isinstance(first, dict):
                cvss_data = first.get("cvssData") or {}
                score = cvss_data.get("baseScore")
                sev = str(cvss_data.get("baseSeverity") or first.get("baseSeverity") or "UNKNOWN").upper()
                return (float(score) if score is not None else None), sev, key.replace("cvssMetric", "")
    return None, "UNKNOWN", "none"


def _extract_cwes(weaknesses: list[Any]) -> list[str]:
    cwes: set[str] = set()
    for wk in weaknesses or []:
        if not isinstance(wk, dict):
            continue
        for desc in wk.get("description") or []:
            val = str((desc or {}).get("value", "")).upper()
            if val.startswith("CWE-"):
                cwes.add(val)
    return sorted(cwes)


def _extract_cpes(configurations: list[Any]) -> list[str]:
    cpes: list[str] = []
    for cfg in configurations or []:
        if not isinstance(cfg, dict):
            continue
        for node in cfg.get("nodes") or []:
            if not isinstance(node, dict):
                continue
            for cm in node.get("cpeMatch") or []:
                crit = (cm or {}).get("criteria")
                if isinstance(crit, str):
                    cpes.append(crit)
    return cpes


def filter_nvd(
    feed: dict[str, Any],
    *,
    min_score: float = 0.0,
    severities: set[str] | None = None,
    cwes: set[str] | None = None,
    keyword: str | None = None,
    cpe_match: str | None = None,
    published_after: date | None = None,
    published_before: date | None = None,
) -> dict[str, Any]:
    vulns = feed.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError("NVD JSON must contain a 'vulnerabilities' array (API v2 format).")

    results: list[dict[str, Any]] = []
    sev_counts: dict[str, int] = {}

    for item in vulns:
        cve = (item or {}).get("cve") if isinstance(item, dict) else None
        if not isinstance(cve, dict):
            continue
        cve_id = str(cve.get("id", "unknown"))
        pub_raw = str(cve.get("published", ""))
        pub_date: date | None = None
        if len(pub_raw) >= 10:
            try:
                pub_date = date.fromisoformat(pub_raw[:10])
            except ValueError:
                pub_date = None

        if published_after and (pub_date is None or pub_date < published_after):
            continue
        if published_before and (pub_date is None or pub_date > published_before):
            continue

        score, severity, cvss_ver = _extract_cvss(cve.get("metrics") or {})
        if (score or 0.0) < min_score:
            continue
        if severities and severity not in severities:
            continue

        cve_cwes = _extract_cwes(cve.get("weaknesses") or [])
        if cwes and not (set(cve_cwes) & cwes):
            continue

        en_desc = next(
            (str(d.get("value", "")) for d in (cve.get("descriptions") or []) if isinstance(d, dict) and d.get("lang") == "en"),
            "",
        )
        if keyword and keyword.lower() not in en_desc.lower():
            continue

        cpes = _extract_cpes(cve.get("configurations") or [])
        if cpe_match and not any(cpe_match.lower() in c.lower() for c in cpes):
            continue

        sev_counts[severity] = sev_counts.get(severity, 0) + 1
        results.append(
            {
                "id": cve_id,
                "published": pub_raw or None,
                "cvss_score": score,
                "cvss_version": cvss_ver,
                "severity": severity,
                "cwes": cve_cwes,
                "cpe_count": len(cpes),
                "description": en_desc[:280],
            }
        )

    results.sort(key=lambda r: (-(r["cvss_score"] or 0.0), r["id"]))
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "generated_at": utc_now_iso(),
        "total_input_cves": len(vulns),
        "matched_count": len(results),
        "severity_summary": sev_counts,
        "results": results,
        "limitations": [
            "CPE substring matching does not evaluate versionStartIncluding/versionEndExcluding bounds.",
        ],
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Filter saved NIST NVD API v2 JSON feeds offline.")
    parser.add_argument("--input", required=True, help="Path to saved NVD API v2 JSON file.")
    parser.add_argument("--min-score", type=float, default=0.0, help="Minimum CVSS base score.")
    parser.add_argument("--severity", action="append", default=[], help="Filter by severity (repeatable).")
    parser.add_argument("--cwe", action="append", default=[], help="Filter by CWE ID (repeatable, e.g., CWE-79).")
    parser.add_argument("--keyword", help="Case-insensitive description substring filter.")
    parser.add_argument("--cpe-match", help="Substring filter across CPE criteria strings.")
    parser.add_argument("--published-after", help="ISO date YYYY-MM-DD (inclusive).")
    parser.add_argument("--published-before", help="ISO date YYYY-MM-DD (inclusive).")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--output", help="Optional output path.")
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default="WARNING")
    parser.add_argument("--log-json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("NVD JSON file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        feed = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(feed, dict):
            raise ValueError("NVD JSON root must be an object.")
        pa = date.fromisoformat(args.published_after) if args.published_after else None
        pb = date.fromisoformat(args.published_before) if args.published_before else None
        payload = filter_nvd(
            feed,
            min_score=args.min_score,
            severities={s.upper() for s in args.severity} if args.severity else None,
            cwes={c.upper() for c in args.cwe} if args.cwe else None,
            keyword=args.keyword,
            cpe_match=args.cpe_match,
            published_after=pa,
            published_before=pb,
        )
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR

    if args.format == "json":
        rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    else:
        lines = [
            f"SENTINEL-X | {TOOL_NAME} v{TOOL_VERSION}",
            f"Matched: {payload['matched_count']}/{payload['total_input_cves']} | Severities: {payload['severity_summary']}",
        ]
        for r in payload["results"]:
            lines.append(f"  - {r['id']} [{r['severity']} {r['cvss_score']}] CWE={r['cwes']} :: {r['description'][:100]}")
        rendered = "\n".join(lines) + "\n"

    if args.output:
        atomic_write_text(args.output, rendered)
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
