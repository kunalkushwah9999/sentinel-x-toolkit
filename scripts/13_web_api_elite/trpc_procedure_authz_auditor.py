#!/usr/bin/env python3
"""Static tRPC (TypeScript API) procedure authorization & input-validation auditor (CWE-862).

Flags:
- `publicProcedure` chained with `.mutation(` (unauthenticated state-changing mutation!)
- Procedures omitting `.input(` schema validation (Zod/Yup/Valibot)
- Sensitive procedure names (`delete`, `admin`, `updateRole`, `billing`, `refund`) bound to `publicProcedure`

Usage example:
    python3 scripts/13_web_api_elite/trpc_procedure_authz_auditor.py --input ./src/server --format json

Limitations & false-positive notes:
- Intentionally public mutations (e.g., `signup`, `contactForm`) may legitimately use `publicProcedure`.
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

TOOL_NAME = "trpc_procedure_authz_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".next", "dist", "build"}
SCAN_EXTS = {".ts", ".tsx", ".js", ".mjs"}

PUB_MUT_RE = re.compile(r"(\w+)\s*:\s*publicProcedure[\s\S]{0,180}?\.mutation\s*\(")
SENS_NAME_RE = re.compile(r"(?:delete|remove|admin|role|billing|refund|payout|impersonat|update|create|invite)", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    if "publicProcedure" not in content and "protectedProcedure" not in content:
        return []
    findings: list[Finding] = []
    for m in PUB_MUT_RE.finditer(content):
        name = m.group(1)
        snippet = m.group(0)
        ln = content[:m.start()].count("\n") + 1
        sev = "high" if SENS_NAME_RE.search(name) else "medium"
        findings.append(Finding("TRPC-PUBLIC-MUTATION", f"tRPC mutation '{name}' uses publicProcedure instead of protectedProcedure", sev, "potential", f"{rel}:{ln}", "Public tRPC mutations bypass authentication middleware unless checked manually (CWE-862).", "Switch to `protectedProcedure` / `adminProcedure` unless explicitly unauthenticated (e.g., login/signup).", "CWE-862", "medium"))
        if ".input(" not in snippet:
            findings.append(Finding("TRPC-MUTATION-NO-INPUT-SCHEMA", f"tRPC mutation '{name}' lacks visible .input() validation schema", "medium", "potential", f"{rel}:{ln}", "Unvalidated mutation inputs weaken API input integrity.", "Attach `.input(z.object({...}))` before `.mutation(...)`.", "CWE-20", "medium"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.relative_to(target_path).parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static tRPC source review only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static tRPC procedure authorization and input-validation auditor.")
    parser.add_argument("--input", required=True, help="File or directory to audit.")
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
    except Exception as exc:
        logger.error("Audit failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
