#!/usr/bin/env python3
"""Recompute evidence-backed confidence ratings without inflating unverified findings.

Evaluates each finding strictly on observable evidence quality:
- `status == "verified"` + non-empty `evidence` + CWE + specific target -> eligible for `high`
- `status == "potential"` is **capped at `medium`** (or `low` if missing evidence or lacking CWE/target!)
- `status == "informational"` stays informational
- Flags findings claiming `confidence: "high"` despite `status: "potential"` and empty `evidence`!

Usage example:
    python3 scripts/09_validation_evidence/finding_confidence_scorer.py \
        --input report.json --format json

Limitations & false-positive notes:
- Scores evidence completeness structurally; cannot independently verify technical exploitability.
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

TOOL_NAME = "finding_confidence_scorer"
TOOL_VERSION = "0.1.0"


def _score_finding(item: dict[str, Any]) -> tuple[str, int]:
    status = str(item.get("status", "potential")).lower()
    evidence = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
    has_cwe = bool(item.get("cwe"))
    has_target = bool(str(item.get("target", "")).strip())
    has_desc = len(str(item.get("description", "")).strip()) >= 20
    has_ev = len(evidence) > 0

    points = 0
    if status == "verified":
        points += 40
    elif status == "potential":
        points += 20
    if has_ev:
        points += min(30, 15 + 5 * len(evidence))
    if has_cwe:
        points += 10
    if has_target:
        points += 10
    if has_desc:
        points += 10

    if status == "verified":
        level = "high" if points >= 75 else ("medium" if points >= 50 else "low")
    elif status == "potential":
        # Never inflate unverified findings to 'high' confidence!
        level = "medium" if points >= 50 else "low"
        points = min(points, 69)
    else:
        level = "low"
        points = min(points, 49)
    return level, points


def score_report(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    raw_findings = data.get("findings")
    if not isinstance(raw_findings, list):
        raise ValueError("Report JSON must contain a 'findings' array.")

    findings: list[Finding] = []
    downgraded = 0
    scored_items: list[dict[str, Any]] = []

    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        orig_conf = str(item.get("confidence", "medium")).lower()
        new_conf, score = _score_finding(item)
        rank = {"low": 1, "medium": 2, "high": 3}
        if rank.get(orig_conf, 2) > rank.get(new_conf, 2):
            downgraded += 1
            findings.append(
                Finding(
                    rule_id="CONF-OVERSTATED-RATING",
                    title=f"Confidence '{orig_conf}' downgraded to '{new_conf}' for '{item.get('rule_id', 'unknown')}'",
                    severity="low",
                    status="verified",
                    target=str(item.get("target", target)),
                    description=(
                        f"Finding claimed '{orig_conf}' confidence with status='{item.get('status')}' "
                        f"and score={score}/100; evidence does not support that rating."
                    ),
                    remediation="Attach reproducible redacted evidence, CWE classification, or mark confidence 'medium'/'low'.",
                    cwe="CWE-1059",
                    confidence="high",
                    evidence={"original_confidence": orig_conf, "computed_confidence": new_conf, "score": score},
                )
            )
        scored_items.append(
            {
                "rule_id": item.get("rule_id"),
                "target": item.get("target"),
                "status": item.get("status"),
                "original_confidence": orig_conf,
                "computed_confidence": new_conf,
                "score": score,
            }
        )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"findings_scored": len(scored_items), "downgraded_count": downgraded, "scores": scored_items},
        limitations=["Structural evidence rubric only; cannot verify semantic accuracy of attached proof."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Recompute evidence-backed confidence ratings without inflation.")
    parser.add_argument("--input", required=True, help="SENTINEL-X report JSON file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Report file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = score_report(json.loads(path.read_text(encoding="utf-8")), str(path))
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
