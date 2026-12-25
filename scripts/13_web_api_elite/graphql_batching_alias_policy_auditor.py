#!/usr/bin/env python3
"""Audit GraphQL server configs for batching, alias, introspection, and depth/cost defenses.

Original defensive auditor informed by `doyensec/inql` GraphQL security research
(no code copied; zero exploit batch payloads generated):
- Flags `introspection: true` / missing production introspection disable
- Flags `allowBatchedHttpRequests: true` / `batch: true` (batch brute-force / rate-limit bypass risk)
- Flags `debug: true` / `includeStacktraceInErrorResponses: true` / GraphiQL / Playground enabled
- Notes missing depth-limit / complexity-limit / alias-limit validation plugins in Apollo/Yoga/Graphene/Strawberry

Usage example:
    python3 scripts/13_web_api_elite/graphql_batching_alias_policy_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Gateway/WAF query limits outside the server config file are not detected automatically.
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

TOOL_NAME = "graphql_batching_alias_policy_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".js", ".ts", ".mjs", ".cjs", ".py", ".json", ".yaml", ".yml"}
GQL_SERVER_RE = re.compile(r"(ApolloServer|createYoga|graphql_http|GraphQLView|graphene|strawberry|ariadne|express-graphql)", re.I)
DEPTH_COST_GUARD_RE = re.compile(r"(depthLimit|QueryDepthLimiter|costLimit|queryComplexity|maxAliases|aliasLimit|maxTokens|persistedQuer)", re.I)

RULES: list[tuple[str, str, str, re.Pattern[str], str, str]] = [
    ("GQL-CFG-INTROSPECTION-ON", "medium", "CWE-200", re.compile(r"\bintrospection\s*[:=]\s*(?:true|True)\b"), "GraphQL introspection explicitly enabled", "Disable introspection in production (`introspection: process.env.NODE_ENV !== 'production'`)."),
    ("GQL-CFG-BATCHING-ON", "high", "CWE-770", re.compile(r"\b(?:allowBatchedHttpRequests|allow_batching|batch)\s*[:=]\s*(?:true|True)\b"), "GraphQL HTTP query batching enabled", "Disable batching or enforce strict per-operation rate limits, cost budgets, and max batch size (prevent OTP/auth brute-force bypass)."),
    ("GQL-CFG-PLAYGROUND-ON", "medium", "CWE-489", re.compile(r"\b(?:graphiql|playground)\s*[:=]\s*(?:true|True)\b"), "GraphiQL/Playground UI enabled", "Disable interactive GraphQL IDE in production deployments."),
    ("GQL-CFG-STACKTRACE-ON", "medium", "CWE-209", re.compile(r"\b(?:includeStacktraceInErrorResponses|debug)\s*[:=]\s*(?:true|True)\b"), "GraphQL debug/stack traces enabled", "Disable stack traces in production GraphQL error responses."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    if not GQL_SERVER_RE.search(content):
        return []
    findings: list[Finding] = []
    for line_no, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        for rule_id, sev, cwe, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{line_no}", f"GraphQL server config '{rule_id}' increases API4/API8 exposure.", rem, cwe, "medium"))
    if not DEPTH_COST_GUARD_RE.search(content):
        findings.append(Finding("GQL-CFG-NO-COMPLEXITY-LIMIT", "GraphQL server config lacks visible depth/complexity/alias limiter", "medium", "potential", rel, "Missing depth/alias/cost limits exposes GraphQL APIs to nested or aliased query DoS (OWASP API4:2023).", "Add query depth limit, alias cap, complexity scoring, and/or persisted queries.", "CWE-400", "medium"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*")) if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(tool=TOOL_NAME, version=TOOL_VERSION, mode="offline-static", target=str(target_path), started_at=started, finished_at=utc_now_iso(), findings=findings, metadata={"files_scanned": len(files)}, limitations=["Static server-config scan; gateway/WAF GraphQL controls are not inspected."], errors=errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit GraphQL server configs for batching, alias, and depth defenses.")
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
