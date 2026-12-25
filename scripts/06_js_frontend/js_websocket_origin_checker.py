#!/usr/bin/env python3
"""Audit WebSocket URLs and origin-validation patterns in frontend/Node JS/TS source code.

Checks:
- Unencrypted `ws://` endpoints (excluding loopback `localhost`/`127.0.0.1`/`::1`)
- Sensitive query params in WebSocket URLs (`?token=`, `?access_token=`, `?api_key=`, `?jwt=`)
  — values stripped/redacted!
- Server-side `ws.Server` / `WebSocketServer` constructors lacking `verifyClient` or Origin check
- `socket.io` / server CORS configs setting `origin: '*'` or `origin: true`

Usage example:
    python3 scripts/06_js_frontend/js_websocket_origin_checker.py \
        --input ./src --format json --fail-on-findings

Limitations & false-positive notes:
- Static code review only; reverse proxies or middleware may enforce Origin checks outside the file.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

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

TOOL_NAME = "js_websocket_origin_checker"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "dist", "build"}
SCAN_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".html", ".json", ".env"}
MAX_FILE_BYTES = 1_500_000

WS_URL_RE = re.compile(r"\b(wss?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+)")
WS_QUERY_SECRET_RE = re.compile(r"[?&](token|access_?token|api_?key|jwt|secret|auth)=", re.I)
WS_SERVER_RE = re.compile(r"\bnew\s+(?:WebSocket\.Server|WebSocketServer|ws\.Server)\s*\(")
SOCKETIO_CORS_ANY_RE = re.compile(r"origin\s*:\s*(?:['\"]\*['\"]|true\b)")
LOOPBACK = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def _collect_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    return [
        p for p in sorted(path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts)
        and p.is_file() and (p.suffix.lower() in SCAN_EXTS or p.name.startswith(".env"))
    ]


def _is_comment(line: str) -> bool:
    return line.lstrip().startswith(("//", "/*", "*"))


def scan_text(content: str, rel_target: str) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    endpoints: set[str] = set()
    lines = content.splitlines()

    for idx, line in enumerate(lines):
        line_no = idx + 1
        if _is_comment(line):
            continue
        for m in WS_URL_RE.finditer(line):
            raw_url = m.group(1)
            parsed = urlparse(raw_url)
            host = (parsed.hostname or "").lower()
            # Always strip query string in inventory/output so tokens are never echoed
            redacted_url = f"{parsed.scheme}://{host}{parsed.path or ''}"
            endpoints.add(redacted_url)

            if parsed.scheme.lower() == "ws" and host not in LOOPBACK:
                findings.append(
                    Finding(
                        rule_id="WS-INSECURE-CLEARTEXT",
                        title=f"Unencrypted ws:// WebSocket URL to '{host}'",
                        severity="high",
                        status="verified",
                        target=f"{rel_target}:{line_no}",
                        description="Plaintext ws:// exposes WebSocket messages and handshake cookies/tokens to interception.",
                        remediation="Upgrade WebSocket endpoint to encrypted `wss://`.",
                        cwe="CWE-319",
                        confidence="high",
                        evidence={"endpoint": redacted_url, "line": line_no},
                    )
                )
            if WS_QUERY_SECRET_RE.search(raw_url):
                findings.append(
                    Finding(
                        rule_id="WS-TOKEN-IN-QUERY",
                        title="WebSocket URL passes credential-like parameter in query string (redacted)",
                        severity="medium",
                        status="potential",
                        target=f"{rel_target}:{line_no}",
                        description="Tokens in WebSocket query strings can appear in proxy access logs.",
                        remediation="Use short-lived single-use handshake tickets or authenticate via cookie/first encrypted message.",
                        cwe="CWE-598",
                        confidence="medium",
                        evidence={"endpoint": redacted_url, "line": line_no, "value_redacted": True},
                    )
                )

        if WS_SERVER_RE.search(line):
            # Bound lookahead to the constructor call itself so subsequent statements don't mask a missing Origin check.
            block = "\n".join(lines[idx:min(len(lines), idx + 10)])
            call_start = block.find("(")
            depth = 0
            call_end = len(block)
            if call_start >= 0:
                for pos in range(call_start, len(block)):
                    if block[pos] == "(":
                        depth += 1
                    elif block[pos] == ")":
                        depth -= 1
                        if depth == 0:
                            call_end = pos + 1
                            break
            ctor_body = block[call_start:call_end] if call_start >= 0 else block
            if "verifyClient" not in ctor_body and "origin" not in ctor_body.lower():
                findings.append(
                    Finding(
                        rule_id="WS-SERVER-NO-ORIGIN-CHECK",
                        title="WebSocket server lacks visible verifyClient/Origin validation",
                        severity="high",
                        status="potential",
                        target=f"{rel_target}:{line_no}",
                        description="Missing Origin verification on cookie-authenticated WebSockets enables Cross-Site WebSocket Hijacking (CSWSH).",
                        remediation="Validate `info.origin` against an exact HTTPS allowlist inside `verifyClient` or upgrade handler.",
                        cwe="CWE-1385",
                        confidence="medium",
                        evidence={"line": line_no},
                        false_positive_notes="Safe if WebSocket auth never uses cookies or Origin is validated in an upstream HTTP upgrade listener.",
                    )
                )

        if SOCKETIO_CORS_ANY_RE.search(line):
            ctx = "\n".join(lines[max(0, idx - 6):min(len(lines), idx + 3)])
            if re.search(r"socket\.?io|io\s*\(|cors|websocket", ctx, re.I):
                findings.append(
                    Finding(
                        rule_id="WS-CORS-WILDCARD-ORIGIN",
                        title="Wildcard/permissive CORS origin on WebSocket/Socket.IO config",
                        severity="medium",
                        status="potential",
                        target=f"{rel_target}:{line_no}",
                        description="Setting `origin: '*'` or `origin: true` allows arbitrary sites to initiate cross-origin socket connections.",
                        remediation="Restrict CORS `origin` to an explicit list of trusted HTTPS origins.",
                        cwe="CWE-942",
                        confidence="medium",
                        evidence={"line": line_no},
                    )
                )

    return findings, sorted(endpoints)


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = _collect_files(target_path)
    findings: list[Finding] = []
    errors: list[str] = []
    all_eps: set[str] = set()

    for fpath in files:
        try:
            if fpath.stat().st_size > MAX_FILE_BYTES:
                continue
            text = fpath.read_text(encoding="utf-8", errors="ignore")
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            f_list, eps = scan_text(text, rel)
            findings.extend(f_list)
            all_eps.update(eps)
        except OSError as exc:
            errors.append(f"{fpath}: {exc}")

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": len(files), "endpoints": sorted(all_eps), "values_redacted": True},
        limitations=["Static scan cannot inspect dynamically constructed WebSocket URLs or proxy-level Origin rules."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Extract WebSocket URLs and audit TLS/Origin hygiene in JS/TS.")
    parser.add_argument("--input", required=True, help="File or directory to scan.")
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
