#!/usr/bin/env python3
"""Offline security-control domain scorecard from SENTINEL-X JSON reports / triage bundles.

Rolls up findings across 10 core web/API domains (`Auth`, `Authz/BOLA`, `Injection`, `SSRF/Files`,
`API Schema`, `CORS/Headers/CSP`, `TLS/Transport`, `Business Logic`, `Frontend/DOM`, `Secrets`)
to produce an executive readiness JSON + Markdown scorecard highlighting weakest domains first!

Usage example:
    python3 scripts/13_web_api_elite/security_control_coverage_scorer.py \
        --input triage_bundle.json --markdown-output scorecard.md --format json

Limitations & false-positive notes:
- Reflects only findings present in supplied reports; zero findings does not prove zero vulnerabilities.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_OK,
    EXIT_RUNTIME_ERROR,
    ToolReport,
    add_common_args,
    atomic_write_text,
    configure_logging,
    emit_report,
    utc_now_iso,
)

TOOL_NAME = "security_control_coverage_scorer"
TOOL_VERSION = "0.1.0"
DOMAIN_CWES: dict[str, set[str]] = {
    "Auth": {"CWE-287", "CWE-306", "CWE-307", "CWE-330", "CWE-347", "CWE-384", "CWE-613", "CWE-620", "CWE-640"},
    "Authz/BOLA": {"CWE-284", "CWE-639", "CWE-862", "CWE-863", "CWE-915"},
    "Injection": {"CWE-78", "CWE-89", "CWE-93", "CWE-94", "CWE-113", "CWE-611", "CWE-643", "CWE-917", "CWE-943", "CWE-1236"},
    "SSRF/Files": {"CWE-22", "CWE-98", "CWE-434", "CWE-829", "CWE-918"},
    "API Schema": {"CWE-400", "CWE-770", "CWE-1059"},
    "CORS/Headers/CSP": {"CWE-346", "CWE-349", "CWE-352", "CWE-444", "CWE-525", "CWE-644", "CWE-693", "CWE-942"},
    "TLS/Transport": {"CWE-295", "CWE-319", "CWE-327", "CWE-614", "CWE-1004"},
    "Business Logic": {"CWE-362", "CWE-602", "CWE-840", "CWE-841"},
    "Frontend/DOM": {"CWE-79", "CWE-601", "CWE-1321"},
    "Secrets": {"CWE-200", "CWE-522", "CWE-532", "CWE-538", "CWE-540", "CWE-598", "CWE-798"},
}
PENALTY = {"critical": 30, "high": 18, "medium": 8, "low": 3, "info": 0}


def score_bundle(data: dict[str, Any], target: str) -> tuple[ToolReport, str]:
    started = utc_now_iso()
    items: list[dict[str, Any]] = []
    if isinstance(data.get("findings"), list) and data["findings"]:
        items = [x for x in data["findings"] if isinstance(x, dict)]
    elif isinstance((data.get("metadata") or {}).get("review_queue"), list):
        items = [x for x in data["metadata"]["review_queue"] if isinstance(x, dict)]

    domain_pen: Counter[str] = Counter()
    domain_cnt: Counter[str] = Counter()
    for it in items:
        cwe = str(it.get("cwe") or "").upper()
        sev = str(it.get("severity") or "info").lower()
        for dom, cwes in DOMAIN_CWES.items():
            if cwe in cwes:
                domain_pen[dom] += PENALTY.get(sev, 0)
                domain_cnt[dom] += 1
                break

    scores = []
    for dom in DOMAIN_CWES:
        sc = max(0, 100 - domain_pen[dom])
        scores.append({"domain": dom, "health_score": sc, "finding_count": domain_cnt[dom]})
    scores.sort(key=lambda x: (x["health_score"], -x["finding_count"], x["domain"]))
    overall = round(sum(s["health_score"] for s in scores) / len(scores), 1)

    md = ["# Security Control Domain Scorecard", "", f"- Overall defensive score (input-scoped): **{overall}/100**", "", "| Domain | Score | Findings |", "|---|---:|---:|"]
    for s in scores:
        md.append(f"| {s['domain']} | {s['health_score']}/100 | {s['finding_count']} |")

    report = ToolReport(TOOL_NAME, TOOL_VERSION, "offline-scorecard", target, started, utc_now_iso(), [], {"overall_score": overall, "domains": scores, "items_evaluated": len(items)}, ["Score reflects only findings supplied in the input report."])
    return report, "\n".join(md) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Generate a 10-domain defensive security scorecard from JSON/triage reports.")
    parser.add_argument("--input", required=True, help="SENTINEL-X JSON report or triage bundle.")
    parser.add_argument("--markdown-output", help="Optional Markdown scorecard path.")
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
        report, md = score_bundle(json.loads(path.read_text(encoding="utf-8")), str(path))
        if args.markdown_output:
            atomic_write_text(args.markdown_output, md)
        emit_report(report, fmt=args.format, output_path=args.output)
        return EXIT_OK
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid JSON: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
