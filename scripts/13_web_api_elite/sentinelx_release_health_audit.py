#!/usr/bin/env python3
"""Self-auditing quality checker for a local SENTINEL-X toolkit checkout.

Verifies repository integrity offline:
- Every `Tested` script row in `INVENTORY.md` exists under `scripts/*/*.py`
- Every existing script under `scripts/*/*.py` parses cleanly via `ast.parse`
- Reports scripts missing a matching `tests/test_<stem>.py` unit-test file
- Reports orphan scripts on disk missing from `INVENTORY.md`

Usage example:
    python3 scripts/13_web_api_elite/sentinelx_release_health_audit.py --repo . --format json

Limitations & false-positive notes:
- Structural/syntax repository check only; execute `pytest` separately for behavioral tests.
"""

from __future__ import annotations

import argparse
import ast
import re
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

TOOL_NAME = "sentinelx_release_health_audit"
TOOL_VERSION = "0.1.0"
INV_ROW_RE = re.compile(r"^\|\s*\d+\s*\|\s*`([a-z0-9_]+\.py)`\s*\|.*\|\s*(Tested|Implemented|Planned|Needs Fix|Not Applicable)\s*\|$", re.M)


def audit_repo(repo_dir: Path) -> ToolReport:
    started = utc_now_iso()
    inv_path = repo_dir / "INVENTORY.md"
    if not inv_path.is_file():
        raise ValueError(f"INVENTORY.md not found in {repo_dir}")

    inv_entries = INV_ROW_RE.findall(inv_path.read_text(encoding="utf-8"))
    tested_names = {name for name, st in inv_entries if st == "Tested"}
    all_inv_names = {name for name, _ in inv_entries}

    disk_scripts = {p.name: p for p in sorted((repo_dir / "scripts").glob("*/*.py"))}
    tests_dir = repo_dir / "tests"
    test_names = {p.name for p in tests_dir.glob("test_*.py")} if tests_dir.is_dir() else set()

    findings: list[Finding] = []
    for name in sorted(tested_names - set(disk_scripts)):
        findings.append(Finding("REPO-MISSING-TESTED-SCRIPT", f"INVENTORY marks '{name}' Tested, but file is missing on disk", "high", "verified", name, "Inventory drift breaks reproducibility.", "Restore missing script or update INVENTORY.md.", None, "high"))
    for name, path in sorted(disk_scripts.items()):
        try:
            ast.parse(path.read_text(encoding="utf-8"))
        except SyntaxError as exc:
            findings.append(Finding("REPO-SYNTAX-ERROR", f"Syntax error in {name}: {exc}", "critical", "verified", str(path.relative_to(repo_dir)), "Broken Python syntax prevents execution.", "Fix syntax error and re-run compileall + pytest.", None, "high"))
        if f"test_{name}" not in test_names:
            findings.append(Finding("REPO-MISSING-UNIT-TEST", f"Script '{name}' lacks matching tests/test_{name}", "medium", "verified", name, "Every Tested script should have a dedicated unit test file.", f"Add `tests/test_{name}`.", None, "high"))
        if name not in all_inv_names:
            findings.append(Finding("REPO-ORPHAN-SCRIPT", f"Script '{name}' exists on disk but is missing from INVENTORY.md", "low", "verified", name, "Unregistered scripts hide coverage metrics.", "Add entry to `INVENTORY.md`.", None, "high"))

    return ToolReport(
        TOOL_NAME,
        TOOL_VERSION,
        "offline-repo-health",
        str(repo_dir),
        started,
        utc_now_iso(),
        findings,
        {
            "inventory_rows": len(inv_entries),
            "inventory_tested": len(tested_names),
            "scripts_on_disk": len(disk_scripts),
            "test_files_found": len(test_names),
        },
        ["Checks inventory parity, syntax, and test-file presence; run pytest to validate runtime behavior."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit a local SENTINEL-X checkout for inventory/test/syntax drift.")
    parser.add_argument("--repo", required=True, help="Path to SENTINEL-X repository root.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    repo_dir = Path(args.repo)
    if not repo_dir.is_dir():
        logger.error("Repo directory not found: %s", repo_dir)
        return EXIT_INPUT_ERROR
    try:
        report = audit_repo(repo_dir)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except ValueError as exc:
        logger.error("Invalid repo layout: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
