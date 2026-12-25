#!/usr/bin/env python3
"""Audit Cross-Origin Isolation headers (COOP, COEP, CORP) offline.

Checks valid tokens, `unsafe-none` exposure, invalid values, and calculates
whether the response qualifies for browser `crossOriginIsolated` state
(`COOP: same-origin` + `COEP: require-corp` or `credentialless`).

Usage example:
    python3 scripts/02_http_web/coop_coep_corp_auditor.py --input headers.json --format json

Limitations & false-positive notes:
- Strict COOP/COEP can break third-party OAuth popups or un-CORP'd embeds;
  test `same-origin-allow-popups` / `credentialless` before enforcing.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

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

TOOL_NAME = "coop_coep_corp_auditor"
TOOL_VERSION = "0.1.0"
VALID_COOP = {"same-origin", "same-origin-allow-popups", "unsafe-none"}
VALID_COEP = {"require-corp", "credentialless", "unsafe-none"}
VALID_CORP = {"same-origin", "same-site", "cross-origin"}


def audit_isolation(headers: dict[str, str], target: str) -> ToolReport:
    started = utc_now_iso()
    norm = {k.strip().lower(): str(v).strip().lower() for k, v in headers.items()}
    coop = norm.get("cross-origin-opener-policy", "")
    coep = norm.get("cross-origin-embedder-policy", "")
    corp = norm.get("cross-origin-resource-policy", "")
    findings: list[Finding] = []

    if not coop:
        findings.append(Finding("COI-COOP-MISSING", "Missing Cross-Origin-Opener-Policy", "info", "potential", target, "Browser defaults to `unsafe-none`, allowing cross-origin window references.", "Evaluate `Cross-Origin-Opener-Policy: same-origin` (or `same-origin-allow-popups` for OAuth popups).", "CWE-346", "medium"))
    elif coop not in VALID_COOP:
        findings.append(Finding("COI-COOP-INVALID", f"Invalid COOP value '{coop}'", "low", "verified", target, f"Expected one of {sorted(VALID_COOP)}.", "Correct the header directive.", "CWE-16", "high"))
    elif coop == "unsafe-none":
        findings.append(Finding("COI-COOP-UNSAFE-NONE", "COOP explicitly set to 'unsafe-none'", "low", "verified", target, "Disables browsing-context group isolation.", "Use `same-origin` where popups are not required.", "CWE-346", "high"))

    if not coep:
        findings.append(Finding("COI-COEP-MISSING", "Missing Cross-Origin-Embedder-Policy", "info", "potential", target, "Cross-origin subresources are not constrained by COEP.", "Consider `Cross-Origin-Embedder-Policy: require-corp` or `credentialless`.", "CWE-346", "low"))
    elif coep not in VALID_COEP:
        findings.append(Finding("COI-COEP-INVALID", f"Invalid COEP value '{coep}'", "low", "verified", target, f"Expected one of {sorted(VALID_COEP)}.", "Correct the header directive.", "CWE-16", "high"))
    elif coep == "unsafe-none":
        findings.append(Finding("COI-COEP-UNSAFE-NONE", "COEP explicitly set to 'unsafe-none'", "info", "verified", target, "Allows embedding cross-origin resources without explicit opt-in.", "Evaluate `credentialless` or `require-corp`.", "CWE-346", "medium"))

    if not corp:
        findings.append(Finding("COI-CORP-MISSING", "Missing Cross-Origin-Resource-Policy", "info", "potential", target, "Sensitive responses may be readable by cross-origin contexts subject to browser quirks.", "Set `Cross-Origin-Resource-Policy: same-origin` (or `same-site`) on non-public responses.", "CWE-346", "medium"))
    elif corp not in VALID_CORP:
        findings.append(Finding("COI-CORP-INVALID", f"Invalid CORP value '{corp}'", "low", "verified", target, f"Expected one of {sorted(VALID_CORP)}.", "Correct the header directive.", "CWE-16", "high"))

    isolated = (coop == "same-origin") and (coep in {"require-corp", "credentialless"})
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"coop": coop or None, "coep": coep or None, "corp": corp or None, "cross_origin_isolated": isolated},
        limitations=["Does not check whether embedded third-party subresources supply matching CORP/CORS headers."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit COOP, COEP, and CORP response headers offline.")
    parser.add_argument("--input", required=True, help="JSON file of HTTP response headers.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Input JSON must be an object.")
        hdrs = raw.get("headers") if isinstance(raw.get("headers"), dict) else raw
        report = audit_isolation(hdrs, str(raw.get("url", path)))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
