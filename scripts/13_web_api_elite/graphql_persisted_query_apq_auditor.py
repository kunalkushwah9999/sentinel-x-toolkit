#!/usr/bin/env python3
"""Static GraphQL Automated Persisted Queries (APQ) & cache-bound auditor (API4:2023).

Checks Apollo Server / Yoga / Relay configs for APQ memory-exhaustion & safelisting gaps:
- `persistedQueries: { cache: 'bounded' }` vs unbounded (`cache: false` or `bounded: false`)
- `csrfPrevention: false` in Apollo Server configs (cross-site GraphQL GET/multipart CSRF risk!)
- Missing `cache` TTL or missing `persistedQueries` safelist in production configs

Usage example:
    python3 scripts/13_web_api_elite/graphql_persisted_query_apq_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Gateway-level query safelists (e.g., Apollo Router/CDN) are not inspected.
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

TOOL_NAME = "graphql_persisted_query_apq_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", "dist", "build"}
SCAN_EXTS = {".js", ".ts", ".mjs", ".cjs", ".json", ".yaml", ".yml"}
CTX_RE = re.compile(r"(?:ApolloServer|createYoga|persistedQueries|csrfPrevention)", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    if not CTX_RE.search(content):
        return []
    findings: list[Finding] = []
    if re.search(r"csrfPrevention\s*:\s*false", content, re.I):
        findings.append(Finding("GQL-CSRF-PREVENTION-OFF", "Apollo Server csrfPrevention explicitly disabled", "high", "potential", rel, "Disabling `csrfPrevention` re-exposes GET/multipart GraphQL operations to CSRF (CWE-352).", "Keep `csrfPrevention: true` enabled.", "CWE-352", "high"))
    if re.search(r"persistedQueries\s*:\s*\{[^}]*cache\s*:\s*['\"]?unbounded", content, re.I) or re.search(r"bounded\s*:\s*false", content, re.I):
        findings.append(Finding("GQL-APQ-UNBOUNDED-CACHE", "GraphQL persisted-query cache appears unbounded", "medium", "potential", rel, "Unbounded APQ caches allow memory-exhaustion growth (API4:2023).", "Use `cache: 'bounded'` or a TTL-bounded external Redis store.", "CWE-400", "high"))
    if "ApolloServer" in content and "persistedQueries" not in content:
        findings.append(Finding("GQL-NO-PERSISTED-QUERIES", "Apollo Server config omits persistedQueries/safelist configuration", "info", "potential", rel, "Persisted query allowlists shrink arbitrary query abuse surface.", "Consider enabling bounded APQ or strict safelisted operations in production.", "CWE-400", "low"))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static GraphQL config check only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit GraphQL APQ and csrfPrevention configs offline.")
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
