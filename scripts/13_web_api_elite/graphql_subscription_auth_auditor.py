#!/usr/bin/env python3
"""Static GraphQL WebSocket subscription authentication & channel-authz auditor (CWE-862/346).

Inspects JS/TS/Python subscription servers (`graphql-ws`, `useServer`, `SubscriptionServer`,
`pubsub.asyncIterator`, `subscribe`):
- `onConnect` / `useServer` missing token/session verification
- Subscribing to client-supplied `userId`/`tenantId`/`channelId` topic without ownership check
- Missing `Origin` verification on WS upgrade server

Usage example:
    python3 scripts/13_web_api_elite/graphql_subscription_auth_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static heuristics only; upstream WS upgrade middleware may verify auth separately.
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

TOOL_NAME = "graphql_subscription_auth_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", "dist", "build"}
SCAN_EXTS = {".js", ".ts", ".mjs", ".cjs", ".py"}
CTX_RE = re.compile(r"(?:useServer|graphql-ws|SubscriptionServer|asyncIterator|@strawberry\.subscription)", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    if not CTX_RE.search(content):
        return []
    findings: list[Finding] = []
    if not re.search(r"(?:jwt\.verify|verifyToken|verify_token|get_current_user|requireAuth|onConnect|connectionParams|ctx\.user|context\.user)", content, re.I):
        findings.append(Finding("GQL-SUB-NO-AUTH", "GraphQL subscription server lacks visible authentication check", "high", "potential", rel, "Unauthenticated subscriptions expose real-time event streams (API2/API5 / CWE-862).", "Authenticate clients in `onConnect` / handshake context and reject unauthorized sockets.", "CWE-862", "medium"))
    if re.search(r"asyncIterator\s*\([^)]*(?:args|variables)\.(?:userId|tenantId|orgId|channelId|orderId)", content) and not re.search(r"(?:ctx\.user\.id|context\.user\.id|canAccess|isMember|hasAccess)", content, re.I):
        findings.append(Finding("GQL-SUB-UNSCOPED-TOPIC", "Subscription topic uses client userId/tenantId/channelId without ownership guard", "high", "potential", rel, "Subscribing to arbitrary client-supplied topic IDs enables cross-tenant/user eavesdropping (CWE-639).", "Verify authenticated principal owns or belongs to the requested channel before subscribing.", "CWE-639", "medium"))
    if not re.search(r"(?:verifyClient|allowedOrigins|headers\.origin|headers\.get\(['\"]origin)", content, re.I):
        findings.append(Finding("GQL-SUB-NO-ORIGIN-CHECK", "GraphQL subscription server lacks visible Origin validation", "medium", "potential", rel, "Missing Origin checks expose cookie-auth WebSocket subscriptions to CSWSH (CWE-346).", "Validate handshake `Origin` against an exact trusted HTTPS allowlist.", "CWE-346", "medium"))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static source check only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static GraphQL subscription authentication and topic-authz auditor.")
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
