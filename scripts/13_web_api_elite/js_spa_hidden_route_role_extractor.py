#!/usr/bin/env python3
"""Offline SPA JS bundle route & privileged-component extractor (zero network!).

Parses local React/Vue/Angular/JS bundles to surface hidden client routes (`path:`, `<Route`,
`router.push`, `navigate(`) that a low-privilege browser session never renders — classifying
admin/staff/internal/billing routes for server-side BFLA/RBAC verification!

Usage example:
    python3 scripts/13_web_api_elite/js_spa_hidden_route_role_extractor.py --input ./dist --format json

Limitations & false-positive notes:
- Discovering a client route in JS does NOT imply missing server authorization; verify backend
  RBAC strictly using authorized test accounts.
"""

from __future__ import annotations

import argparse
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

TOOL_NAME = "js_spa_hidden_route_role_extractor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__"}
SCAN_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".vue"}
ROUTE_PAT_RE = re.compile(r"""(?:path\s*:\s*['"](/[^'"]*)['"]|<Route[^>]*path=['"](/[^'"]*)['"]|(?:router\.push|navigate)\s*\(\s*['"](/[^'"]*)['"])""")
PRIV_RE = re.compile(r"(?:admin|staff|internal|superadmin|impersonat|billing|audit|debug|ops|console|settings/security)", re.I)


def extract_routes(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.relative_to(target_path).parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    all_routes: set[str] = set()
    priv_routes: set[str] = set()
    errors: list[str] = []
    for fp in files:
        try:
            txt = fp.read_text(encoding="utf-8", errors="ignore")
            for m in ROUTE_PAT_RE.finditer(txt):
                rt = m.group(1) or m.group(2) or m.group(3)
                if rt:
                    all_routes.add(rt)
                    if PRIV_RE.search(rt):
                        priv_routes.add(rt)
        except OSError as exc:
            errors.append(f"{fp}: {exc}")

    findings = [
        Finding(
            rule_id="SPA-PRIVILEGED-CLIENT-ROUTE",
            title=f"Client bundle references privileged route '{rt}' (verify backend RBAC)",
            severity="low",
            status="potential",
            target=rt,
            description="Privileged frontend routes are visible to all users in JS bundles; security depends solely on backend API authorization.",
            remediation="Confirm every backing API endpoint enforces server-side role/admin authorization (OWASP API5:2023).",
            cwe="CWE-602",
            confidence="medium",
        )
        for rt in sorted(priv_routes)
    ]
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-spa-routes", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files), "total_routes": len(all_routes), "privileged_routes": sorted(priv_routes), "all_routes": sorted(all_routes)[:150]}, ["Offline static bundle parsing only; zero live requests sent."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Extract SPA routes and privileged UI paths from local JS bundles.")
    parser.add_argument("--input", required=True, help="JS/TS file or build directory.")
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
        report = extract_routes(target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except Exception as exc:
        logger.error("Extraction failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
