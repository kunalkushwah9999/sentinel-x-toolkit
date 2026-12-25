#!/usr/bin/env python3
"""Compute asset-adjusted likelihood × impact risk tiers with transparent rationale offline.

Maps each finding's severity/status/confidence plus `--exposure` (`internet`/`partner`/`internal`)
and `--data-sensitivity` (`regulated`/`pii`/`internal`/`public`) to an explainable 1–25 score
and risk tier (`critical`, `high`, `medium`, `low`).

Usage example:
    python3 scripts/10_intel_cwe_risk/risk_matrix_calculator.py \
        --input report.json --exposure internet --data-sensitivity pii --format json

Limitations & false-positive notes:
- Transparent qualitative matrix only; calibrate weights to your organization's risk appetite.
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

TOOL_NAME = "risk_matrix_calculator"
TOOL_VERSION = "0.1.0"

SEV_IMPACT = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
EXP_MOD = {"internal": -1, "partner": 0, "internet": 1}
DATA_MOD = {"public": -1, "internal": 0, "pii": 1, "regulated": 1}
CONF_LIKE = {"low": 2, "medium": 3, "high": 4}


def _tier(score: int) -> str:
    if score >= 20:
        return "critical"
    if score >= 12:
        return "high"
    if score >= 6:
        return "medium"
    return "low"


def calculate(data: dict[str, Any], exposure: str, sensitivity: str, target: str) -> ToolReport:
    started = utc_now_iso()
    raw_findings = data.get("findings")
    if not isinstance(raw_findings, list):
        raise ValueError("Input JSON must contain a 'findings' array.")

    ranked: list[dict[str, Any]] = []
    findings: list[Finding] = []
    for f in raw_findings:
        if not isinstance(f, dict):
            continue
        sev = str(f.get("severity", "medium")).lower()
        conf = str(f.get("confidence", "medium")).lower()
        status = str(f.get("status", "potential")).lower()

        base_imp = SEV_IMPACT.get(sev, 3)
        impact = max(1, min(5, base_imp + DATA_MOD[sensitivity]))
        base_like = CONF_LIKE.get(conf, 3) + (1 if status == "verified" else 0)
        likelihood = max(1, min(5, base_like + EXP_MOD[exposure]))
        score = impact * likelihood
        tier = _tier(score)
        rationale = f"impact={impact} (sev={sev}, data={sensitivity}) x likelihood={likelihood} (conf={conf}, status={status}, exp={exposure}) = {score}/25 -> {tier}"
        ranked.append({"rule_id": f.get("rule_id"), "target": f.get("target"), "impact": impact, "likelihood": likelihood, "score": score, "risk_tier": tier, "rationale": rationale})
        if tier in {"critical", "high"}:
            findings.append(Finding(f"RISK-{tier.upper()}", f"[{tier.upper()} {score}/25] {f.get('rule_id', 'unknown')}", tier, "verified" if status == "verified" else "potential", str(f.get("target", target)), rationale, str(f.get("remediation") or "Prioritize remediation per risk tier."), f.get("cwe"), conf, evidence={"score": score, "impact": impact, "likelihood": likelihood}))

    ranked.sort(key=lambda x: x["score"], reverse=True)
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"exposure": exposure, "data_sensitivity": sensitivity, "ranked_findings": ranked},
        limitations=["Deterministic qualitative matrix; validate mitigating controls manually."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Compute asset-adjusted likelihood x impact risk matrix offline.")
    parser.add_argument("--input", required=True, help="SENTINEL-X report JSON file.")
    parser.add_argument("--exposure", choices=("internet", "partner", "internal"), default="internet")
    parser.add_argument("--data-sensitivity", choices=("regulated", "pii", "internal", "public"), default="internal")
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
        report = calculate(json.loads(path.read_text(encoding="utf-8")), args.exposure, args.data_sensitivity, str(path))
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
