#!/usr/bin/env python3
"""Deterministic CVSS v3.1 Base Score calculator & inflated-severity sanity checker.

Implements the official FIRST CVSS v3.1 Base Score specification in pure stdlib Python:
- Parses vectors like `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`
- Computes exact Roundup Base Score, Exploitability sub-score, Impact sub-score, and Severity band
- Optional `--claimed-severity` sanity check flags overstated labels (e.g., labeling a 6.5 Medium
  finding as Critical — helping produce accurate, triager-respected reports!)

Usage example:
    python3 scripts/13_web_api_elite/cvss31_base_score_calculator.py \
        --vector "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" --claimed-severity high --format json

Limitations & false-positive notes:
- Computes Base Score only (not Temporal/Environmental metrics); verify vector metric choices
  against realistic impact and prerequisites.
"""

from __future__ import annotations

import argparse
import math
import sys

REPO_ROOT = Path = __import__("pathlib").Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_OK,
    Finding,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)

TOOL_NAME = "cvss31_base_score_calculator"
TOOL_VERSION = "0.1.0"

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
UI = {"N": 0.85, "R": 0.62}
CIA = {"N": 0.0, "L": 0.22, "H": 0.56}


def _roundup(val: float) -> float:
    int_input = round(val * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def _band(score: float) -> str:
    if score == 0.0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def calculate_cvss31(vector: str) -> dict[str, object]:
    parts = vector.strip().split("/")
    if not parts or parts[0] != "CVSS:3.1":
        raise ValueError("Vector must start with 'CVSS:3.1/'.")
    m: dict[str, str] = {}
    for p in parts[1:]:
        if ":" not in p:
            raise ValueError(f"Invalid metric segment: {p}")
        k, v = p.split(":", 1)
        m[k] = v
    req = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    missing = [k for k in req if k not in m]
    if missing:
        raise ValueError(f"Missing CVSS metrics: {missing}")
    if m["S"] not in ("U", "C"):
        raise ValueError(f"Invalid Scope: {m['S']}")

    scope_changed = m["S"] == "C"
    av = AV[m["AV"]]
    ac = AC[m["AC"]]
    pr = (PR_C if scope_changed else PR_U)[m["PR"]]
    ui = UI[m["UI"]]
    c, i, a = CIA[m["C"]], CIA[m["I"]], CIA[m["A"]]

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        base = 0.0
    elif scope_changed:
        base = _roundup(min(1.08 * (impact + exploitability), 10.0))
    else:
        base = _roundup(min(impact + exploitability, 10.0))
    return {
        "vector": vector.strip(),
        "base_score": base,
        "severity": _band(base),
        "impact_subscore": round(max(0.0, impact), 2),
        "exploitability_subscore": round(exploitability, 2),
        "metrics": m,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Calculate CVSS v3.1 Base Score and validate claimed severity.")
    parser.add_argument("--vector", required=True, help="CVSS:3.1/... vector string.")
    parser.add_argument("--claimed-severity", choices=("none", "low", "medium", "high", "critical"))
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    started = utc_now_iso()
    try:
        res = calculate_cvss31(args.vector)
        findings: list[Finding] = []
        if args.claimed_severity and args.claimed_severity != res["severity"]:
            findings.append(
                Finding(
                    "CVSS-SEVERITY-MISMATCH",
                    f"Claimed severity '{args.claimed_severity}' mismatches CVSS {res['base_score']} ({res['severity']})",
                    "medium",
                    "verified",
                    res["vector"],
                    "Aligning written severity labels with CVSS v3.1 calculations improves triage credibility.",
                    f"Update report severity to '{res['severity']}' or justify environmental risk adjustments explicitly.",
                    None,
                    "high",
                )
            )
        report = ToolReport(TOOL_NAME, TOOL_VERSION, "offline-cvss31", str(res["vector"]), started, utc_now_iso(), findings, res, ["Calculates FIRST CVSS v3.1 Base Score only."])
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings) if findings else EXIT_OK
    except (ValueError, KeyError) as exc:
        logger.error("Invalid CVSS v3.1 vector: %s", exc)
        return EXIT_INPUT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
