#!/usr/bin/env python3
"""Offline validator for Sigma-style web/API detection YAML rules (purple-team hygiene).

Validates YAML safely via `yaml.safe_load`:
- Required top-level fields: `title`, `id`, `status`, `level`, `logsource`, `detection`
- Ensures `detection.condition` exists and references defined selection keys
- Flags overly broad wildcard-only match values (`"*"`) causing alert storms
- Validates `level` is in `informational`/`low`/`medium`/`high`/`critical`

Usage example:
    python3 scripts/13_web_api_elite/sigma_like_web_rule_validator.py --input ./rules --format json

Limitations & false-positive notes:
- Structural hygiene lint only; test detection efficacy against benign & synthetic test logs.
"""

from __future__ import annotations

import argparse
import re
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

TOOL_NAME = "sigma_like_web_rule_validator"
TOOL_VERSION = "0.1.0"
VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}
REQUIRED_KEYS = ("title", "id", "status", "level", "logsource", "detection")
COND_KW = {"and", "or", "not", "all", "of", "them", "1"}


def _has_bare_wildcard(obj: Any) -> bool:
    if isinstance(obj, str):
        return obj.strip() == "*"
    if isinstance(obj, list):
        return any(_has_bare_wildcard(x) for x in obj)
    if isinstance(obj, dict):
        return any(_has_bare_wildcard(v) for v in obj.values())
    return False


def validate_rule(data: dict[str, Any], rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for k in REQUIRED_KEYS:
        if k not in data:
            findings.append(Finding("SIGMA-MISSING-FIELD", f"Detection rule missing required field '{k}'", "medium", "verified", rel, "Missing metadata breaks SIEM rule import and ownership tracking.", f"Add `{k}` field to the rule YAML.", None, "high"))
    lvl = str(data.get("level") or "").lower()
    if lvl and lvl not in VALID_LEVELS:
        findings.append(Finding("SIGMA-INVALID-LEVEL", f"Invalid rule severity level '{lvl}'", "low", "verified", rel, f"Expected one of {sorted(VALID_LEVELS)}.", "Normalize `level` value.", None, "high"))
    det = data.get("detection")
    if isinstance(det, dict):
        cond = str(det.get("condition") or "").strip()
        sel_keys = {k for k in det if k != "condition"}
        if not cond:
            findings.append(Finding("SIGMA-MISSING-CONDITION", "detection block omits 'condition'", "high", "verified", rel, "Rule cannot evaluate without a `condition` expression.", "Define `detection.condition`.", None, "high"))
        else:
            for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", cond):
                if tok.lower() not in COND_KW and tok not in sel_keys:
                    findings.append(Finding("SIGMA-UNKNOWN-CONDITION-REF", f"Condition references undefined key '{tok}'", "high", "verified", rel, "Broken selection reference causes rule compilation failure.", f"Define `{tok}` under `detection` or fix condition.", None, "high"))
        if _has_bare_wildcard(det):
            findings.append(Finding("SIGMA-BARE-WILDCARD", "detection selection contains bare '*' wildcard value", "medium", "verified", rel, "Bare wildcard matches create excessive false-positive alerts.", "Narrow the match pattern to concrete indicators.", None, "high"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    import yaml

    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else sorted(list(target_path.rglob("*.yml")) + list(target_path.rglob("*.yaml")))
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            data = yaml.safe_load(fp.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Rule YAML must be a mapping.")
            findings.extend(validate_rule(data, rel))
        except Exception as exc:
            errors.append(f"{fp.name}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-sigma-lint", str(target_path), started, utc_now_iso(), findings, {"rules_scanned": len(files)}, ["Safe YAML schema hygiene validation only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate Sigma-style web/API detection YAML rules offline.")
    parser.add_argument("--input", required=True, help="YAML rule file or directory.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR
    try:
        report = audit_path(target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
