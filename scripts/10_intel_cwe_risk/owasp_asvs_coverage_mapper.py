#!/usr/bin/env python3
"""Map SENTINEL-X findings to OWASP ASVS v4.0 verification categories offline.

Groups findings by ASVS chapters (`V2 Authentication`, `V3 Session Management`, `V4 Access Control`,
`V5 Validation/Sanitization`, `V6 Stored Cryptography`, `V7 Error/Logging`, `V8 Data Protection`,
`V9 Communications`, `V10 Malicious Code`, `V12 Files/Resources`, `V13 API/Web Service`, `V14 Configuration`).

Usage example:
    python3 scripts/10_intel_cwe_risk/owasp_asvs_coverage_mapper.py --input report.json --format json

Limitations & false-positive notes:
- Maps findings via CWE IDs and rule prefixes; automated scans cannot prove full ASVS compliance.
"""

from __future__ import annotations

import argparse
import json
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
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)

TOOL_NAME = "owasp_asvs_coverage_mapper"
TOOL_VERSION = "0.1.0"

CWE_TO_ASVS: dict[str, str] = {
    "CWE-287": "V2 Authentication",
    "CWE-306": "V2 Authentication",
    "CWE-307": "V2 Authentication",
    "CWE-308": "V2 Authentication",
    "CWE-521": "V2 Authentication",
    "CWE-916": "V2 Authentication",
    "CWE-352": "V3 Session Management",
    "CWE-384": "V3 Session Management",
    "CWE-613": "V3 Session Management",
    "CWE-614": "V3 Session Management",
    "CWE-1004": "V3 Session Management",
    "CWE-250": "V4 Access Control",
    "CWE-269": "V4 Access Control",
    "CWE-284": "V4 Access Control",
    "CWE-636": "V4 Access Control",
    "CWE-862": "V4 Access Control",
    "CWE-863": "V4 Access Control",
    "CWE-20": "V5 Validation, Sanitization and Encoding",
    "CWE-78": "V5 Validation, Sanitization and Encoding",
    "CWE-79": "V5 Validation, Sanitization and Encoding",
    "CWE-89": "V5 Validation, Sanitization and Encoding",
    "CWE-113": "V5 Validation, Sanitization and Encoding",
    "CWE-502": "V5 Validation, Sanitization and Encoding",
    "CWE-611": "V5 Validation, Sanitization and Encoding",
    "CWE-943": "V5 Validation, Sanitization and Encoding",
    "CWE-1321": "V5 Validation, Sanitization and Encoding",
    "CWE-326": "V6 Stored Cryptography",
    "CWE-327": "V6 Stored Cryptography",
    "CWE-328": "V6 Stored Cryptography",
    "CWE-330": "V6 Stored Cryptography",
    "CWE-338": "V6 Stored Cryptography",
    "CWE-760": "V6 Stored Cryptography",
    "CWE-117": "V7 Error Handling and Logging",
    "CWE-209": "V7 Error Handling and Logging",
    "CWE-532": "V7 Error Handling and Logging",
    "CWE-200": "V8 Data Protection",
    "CWE-312": "V8 Data Protection",
    "CWE-359": "V8 Data Protection",
    "CWE-525": "V8 Data Protection",
    "CWE-598": "V8 Data Protection",
    "CWE-295": "V9 Communications",
    "CWE-297": "V9 Communications",
    "CWE-298": "V9 Communications",
    "CWE-319": "V9 Communications",
    "CWE-829": "V10 Malicious Code",
    "CWE-22": "V12 Files and Resources",
    "CWE-434": "V12 Files and Resources",
    "CWE-400": "V13 API and Web Service",
    "CWE-770": "V13 API and Web Service",
    "CWE-918": "V13 API and Web Service",
    "CWE-942": "V13 API and Web Service",
    "CWE-489": "V14 Configuration",
    "CWE-601": "V14 Configuration",
    "CWE-693": "V14 Configuration",
    "CWE-1021": "V14 Configuration",
    "CWE-1104": "V14 Configuration",
}


def map_asvs(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    raw_findings = data.get("findings")
    if not isinstance(raw_findings, list):
        raise ValueError("Input JSON must contain a 'findings' array.")

    chapters: dict[str, list[str]] = defaultdict(list)
    unmapped = 0
    for f in raw_findings:
        if not isinstance(f, dict):
            continue
        cwe = str(f.get("cwe") or "").upper()
        chap = CWE_TO_ASVS.get(cwe)
        if chap:
            chapters[chap].append(str(f.get("rule_id", "unknown")))
        else:
            unmapped += 1

    summary = {k: {"count": len(v), "rules": sorted(set(v))} for k, v in sorted(chapters.items())}
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=[],
        metadata={
            "total_findings": len(raw_findings),
            "mapped_chapters": len(summary),
            "unmapped_findings": unmapped,
            "asvs_rollup": summary,
        },
        limitations=["CWE-to-ASVS mapping highlights impacted control families; zero findings does NOT certify ASVS pass."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Map SENTINEL-X findings to OWASP ASVS v4.0 categories offline.")
    parser.add_argument("--input", required=True, help="SENTINEL-X report JSON file.")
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
        report = map_asvs(json.loads(path.read_text(encoding="utf-8")), str(path))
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
