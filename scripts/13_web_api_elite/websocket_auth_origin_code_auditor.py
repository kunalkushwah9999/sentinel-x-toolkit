#!/usr/bin/env python3
"""Static server-side WebSocket security auditor for CSWSH & channel authz (CWE-346 / CWE-862).

Checks Node (`ws`, `socket.io`), FastAPI/Starlette `WebSocket`, and Django Channels code:
- Missing `Origin` header validation (Cross-Site WebSocket Hijacking risk!)
- Wildcard CORS origin (`origin: '*'` / `allow_origins=["*"]`) on Socket.IO / WS servers
- Missing authentication check in handshake/connection handler
- Trusting client-supplied `room`/`channel`/`userId` on `join`/`subscribe` events without ownership check

Usage example:
    python3 scripts/13_web_api_elite/websocket_auth_origin_code_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Reverse-proxy Origin enforcement (Nginx/Envoy) is not visible in application source code.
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

TOOL_NAME = "websocket_auth_origin_code_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".cjs"}
WS_CTX_RE = re.compile(r"(?:new\s+WebSocketServer|socket\.io|SocketIO|websocket_route|@app\.websocket|AsyncWebsocketConsumer|AllowedHostsOriginValidator)", re.I)

WILDCARD_ORIGIN_RE = re.compile(r"""(?:origin\s*:\s*['"]\*['"]|allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]|cors_allowed_origins\s*=\s*['"]\*['"])""", re.I)
ORIGIN_CHECK_RE = re.compile(r"(?:verifyClient|AllowedHostsOriginValidator|headers\.origin|headers\.get\(['\"]origin['\"]\)|originAllowlist|allowedOrigins)", re.I)
HANDSHAKE_AUTH_RE = re.compile(r"(?:jwt\.verify|verify_token|get_current_user|scope\[['\"]user['\"]\]|handshake\.auth|io\.use\s*\(|authenticate|check_token|session\[['\"]user)", re.I)
ROOM_JOIN_RE = re.compile(r"""(?:socket\.join\s*\(\s*(?:data|msg|payload)\.(?:room|channel|userId|tenantId)|group_add\s*\(\s*(?:data|event)\[)""", re.I)
ROOM_AUTH_RE = re.compile(r"(?:can_join|has_access|is_member|authorized|member_of|socket\.user|scope\[['\"]user['\"]\])", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    if not WS_CTX_RE.search(content):
        return []
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        if WILDCARD_ORIGIN_RE.search(line):
            findings.append(Finding("WS-WILDCARD-ORIGIN", "WebSocket server permits wildcard origin '*'", "high", "potential", f"{rel}:{idx}", "Wildcard origin permits arbitrary cross-origin WebSocket handshakes (CSWSH risk).", "Restrict WebSocket origins to an explicit HTTPS allowlist.", "CWE-346", "high"))
        if ROOM_JOIN_RE.search(line) and not ROOM_AUTH_RE.search(content):
            findings.append(Finding("WS-UNCHECKED-ROOM-JOIN", "WebSocket joins client-supplied room/channel without visible membership check", "high", "potential", f"{rel}:{idx}", "Unverified channel joins allow eavesdropping across other users or tenants (CWE-862).", "Validate that the authenticated socket user belongs to the requested room/tenant before joining.", "CWE-862", "medium"))
    if not ORIGIN_CHECK_RE.search(content):
        findings.append(Finding("WS-NO-ORIGIN-VALIDATION", "WebSocket server lacks visible Origin header validation", "medium", "potential", rel, "Missing Origin validation exposes cookie-authenticated WebSockets to CSWSH (CWE-346).", "Check the handshake `Origin` header against an exact trusted allowlist (or use Django `AllowedHostsOriginValidator`).", "CWE-346", "medium"))
    if not HANDSHAKE_AUTH_RE.search(content):
        findings.append(Finding("WS-NO-HANDSHAKE-AUTH", "WebSocket handler lacks visible handshake/connection authentication", "high", "potential", rel, "Unauthenticated WebSocket endpoints allow unauthorized message access or injection.", "Authenticate users during handshake/connection acceptance and close unauthorized sockets immediately.", "CWE-306", "medium"))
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
        limitations=["Static source scan only; proxy-level Origin checks are not inspected."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static auditor for WebSocket Origin, auth, and room-join authorization.")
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
