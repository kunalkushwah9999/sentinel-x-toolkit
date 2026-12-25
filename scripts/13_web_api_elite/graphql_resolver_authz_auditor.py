#!/usr/bin/env python3
"""Static auditor for GraphQL resolver authorization & argument forwarding (API1/API5 / CWE-862).

Scans Python (Strawberry/Graphene/Ariadne) and JS/TS (Apollo/Yoga/GraphQL.js) resolver modules:
- Mutation/admin resolvers lacking `context.user` / `info.context` auth or role checks
- Passing raw GraphQL `args` / `input` directly into ORM `.create()`/`.update()` (mass assignment!)
- Resolvers accepting `userId`/`accountId`/`orgId` arguments without scoping to authenticated context

Usage example:
    python3 scripts/13_web_api_elite/graphql_resolver_authz_auditor.py --input ./graphql --format json

Limitations & false-positive notes:
- Schema-level `@auth` directives enforced by plugins or GraphQL Shield middleware may not
  appear inside individual resolver files.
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

TOOL_NAME = "graphql_resolver_authz_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".cjs"}
GQL_CTX_RE = re.compile(r"(?:resolvers|Mutation\s*:|@strawberry\.mutation|resolve_\w+|parent\s*,\s*args\s*,\s*(?:ctx|context)|info\.context)", re.I)
AUTH_GUARD_RE = re.compile(r"(?:context\.user|ctx\.user|info\.context|requireAuth|isAuthenticated|IsAuthenticated|hasRole|checkRole|permission_classes|context\.role|@auth)", re.I)
RAW_ARGS_ORM_RE = re.compile(r"""\.(?:create|update|updateOne|findByIdAndUpdate)\s*\([^;\n]*\b(?:args|args\.input|input)\b""", re.I)
SENSITIVE_ID_GQL_RE = re.compile(r"""\b(?:args|input)\.(?:userId|accountId|orgId|tenantId|ownerId|orderId)\b""")
OWNER_SCOPE_RE = re.compile(r"""(?:ctx\.user\.id|context\.user\.id|current_user\.id|ownerId\s*===?|tenantId\s*===?)""", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    if not GQL_CTX_RE.search(content):
        return []
    findings: list[Finding] = []
    has_auth = bool(AUTH_GUARD_RE.search(content))

    if re.search(r"(?:Mutation\s*:|@strawberry\.mutation|class\s+\w*Mutation)", content) and not has_auth:
        findings.append(Finding("GQL-RESOLVER-MUTATION-NO-AUTH", "GraphQL mutation module lacks visible context authentication check", "high", "potential", rel, "Unauthenticated GraphQL mutations risk unauthorized state changes (API2/API5 / CWE-862).", "Enforce authentication and role/ownership checks inside every mutation resolver or via schema directives.", "CWE-862", "medium"))

    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        loc = f"{rel}:{idx}"
        if RAW_ARGS_ORM_RE.search(line):
            findings.append(Finding("GQL-RESOLVER-RAW-ARGS-ORM", "GraphQL resolver passes raw args/input into ORM mutation", "high", "potential", loc, "Direct forwarding of GraphQL arguments enables mass assignment (API3 / CWE-915).", "Pick explicitly allowlisted input fields and derive owner/tenant IDs from authenticated context.", "CWE-915", "medium"))
        if SENSITIVE_ID_GQL_RE.search(line) and not OWNER_SCOPE_RE.search(content):
            findings.append(Finding("GQL-RESOLVER-ID-NO-OWNER-SCOPE", "GraphQL resolver reads client object/tenant ID without visible owner check", "high", "potential", loc, "Using client-supplied `userId`/`tenantId`/`orderId` without comparing against `context.user` risks BOLA (API1 / CWE-639).", "Verify ownership/tenant membership against server-authenticated context before returning or modifying data.", "CWE-639", "medium"))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": len(files)},
        limitations=["Static module scan; GraphQL Shield or external gateway auth directives are not inspected."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static auditor for GraphQL resolver authz and argument forwarding.")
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
