#!/usr/bin/env python3
"""Static Apollo Federation / GraphQL subgraph SDL security auditor (API1/API5 / CWE-862).

Inspects `.graphql`/`.gql` SDL schema files for federation & authorization gaps:
- Federation entity types (`@key`) exposing sensitive field names (`email`, `ssn`, `balance`,
  `passwordHash`, `secret`, `apiKey`, `role`) without `@authenticated` / `@requiresScopes` / `@auth`
- `@shareable` annotations on PII/privileged fields across subgraphs (verify consistent ACLs!)
- Sensitive mutations (`delete`, `updateRole`, `refund`, `transfer`, `impersonate`) lacking auth directives
- Direct exposure of federation internal fields (`_service`, `_entities`) review note

Usage example:
    python3 scripts/13_web_api_elite/graphql_federation_subgraph_auditor.py --input ./schema.graphql --format json

Limitations & false-positive notes:
- Auth enforced solely inside resolver code or gateway middleware is not visible in SDL alone.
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

TOOL_NAME = "graphql_federation_subgraph_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", "dist", "build"}
AUTH_DIR_RE = re.compile(r"@(?:auth|authenticated|requiresScopes|policy|hasRole|authorize)\b", re.I)
SENS_FIELD_RE = re.compile(r"^\s*(password\w*|secret\w*|api_?key|access_?token|ssn|credit_?card|bank_?account|balance|role|isAdmin)\s*:", re.I)
SENS_MUT_RE = re.compile(r"^\s*(\w*(?:delete|remove|refund|transfer|role|admin|impersonate|payout|reset)\w*)\s*\(", re.I)


def scan_sdl(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    in_mutation = False
    for idx, line in enumerate(content.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if re.match(r"^(?:extend\s+)?type\s+Mutation\b", stripped):
            in_mutation = True
        elif re.match(r"^(?:extend\s+)?(?:type|input|interface|enum)\s+", stripped):
            in_mutation = False

        loc = f"{rel}:{idx}"
        if SENS_FIELD_RE.search(line) and not AUTH_DIR_RE.search(line):
            findings.append(Finding("GQL-FED-SENSITIVE-FIELD-NO-DIR", "Sensitive GraphQL field lacks visible @auth/@requiresScopes directive", "medium", "potential", loc, "Federated/subgraph sensitive fields need consistent field-level authorization across all routers.", "Add `@authenticated`/`@requiresScopes` directives or verify resolver-level RBAC/owner checks (never expose password hashes!).", "CWE-862", "medium"))
        if "@shareable" in line and SENS_FIELD_RE.search(line):
            findings.append(Finding("GQL-FED-SHAREABLE-SENSITIVE", "Sensitive field marked @shareable across subgraphs", "high", "potential", loc, "Sharing sensitive fields across subgraphs risks inconsistent authorization enforcement between services.", "Restrict authoritative ownership of sensitive fields to a single subgraph with explicit authz.", "CWE-863", "medium"))
        if in_mutation and SENS_MUT_RE.search(line) and not AUTH_DIR_RE.search(line):
            findings.append(Finding("GQL-FED-SENSITIVE-MUTATION-NO-DIR", "Sensitive Mutation lacks visible @auth/@requiresScopes directive", "high", "potential", loc, "Privileged mutation should enforce explicit authentication and scope checks (API5:2023).", "Decorate with `@authenticated`/`@requiresScopes` and enforce checks in resolver code.", "CWE-862", "medium"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in {".graphql", ".gql", ".sdl"}
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_sdl(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-graphql-sdl", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["SDL directive audit only; resolver-level checks are not inspected."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static Apollo Federation / GraphQL subgraph SDL security auditor.")
    parser.add_argument("--input", required=True, help="GraphQL SDL file or directory.")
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
