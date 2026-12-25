#!/usr/bin/env python3
"""Static auditor for OAuth 2.0 / OIDC authorization-code login handlers (CWE-352 / CWE-287).

Checks Python/JS/TS/Java/Go/PHP/Ruby OAuth & OIDC callback/login code for high-impact ATO bugs:
- OAuth authorization request or callback lacking `state` CSRF parameter verification
- Missing PKCE (`code_challenge` / `code_verifier`) on public or modern OAuth flows
- Trusting unverified ID token payloads (`jwt.decode` without verify / base64 splitting)
- Reading `access_token` / `id_token` from URL query strings (referer/log leak risk)
- Implicit grant (`response_type=token`) or disabled `nonce` check in OIDC flows
- Logging OAuth authorization codes, client secrets, or tokens (values never echoed)

Usage example:
    python3 scripts/13_web_api_elite/oauth_oidc_code_flow_auditor.py --input ./auth --format json

Limitations & false-positive notes:
- Static heuristics inspect files mentioning OAuth/OIDC keywords; verify cross-file middleware
  (e.g., Passport/Authlib state stores configured in separate modules).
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

TOOL_NAME = "oauth_oidc_code_flow_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".java", ".go", ".php", ".rb"}
OAUTH_CTX_RE = re.compile(r"(oauth|oidc|openid|authorize|code_challenge|authorization_code|id_token|callback)", re.I)

IMPLICIT_RE = re.compile(r"""response_type['"]?\s*[:=]\s*['"](?:token|id_token(?:\s+token)?)['"]""", re.I)
TOKEN_IN_QUERY_RE = re.compile(r"""(?:req\.query|request\.args|params|searchParams)\s*(?:\.get\s*\(\s*['"]|\[['"]|\.)(?:access_token|id_token|refresh_token|client_secret)""", re.I)
UNVERIFIED_ID_TOKEN_RE = re.compile(r"""(?:verify_signature['"]?\s*:\s*False|jwt\.decode\s*\([^;\n]*id_token|atob\s*\([^;\n]*id_token)""", re.I)
LOG_TOKEN_RE = re.compile(r"""(?:logger\.|logging\.|console\.log|print)\s*\([^;\n]*(?:access_token|id_token|refresh_token|client_secret|auth_code)""", re.I)

STATE_CHECK_RE = re.compile(r"(?:compare_digest|timingSafeEqual|state\s*===?|state\s*!==?|expected_state|saved_state|session\[['\"]oauth_state|req\.session\.state|state:\s*true)", re.I)
PKCE_RE = re.compile(r"(?:code_challenge|code_verifier|pkce|S256)", re.I)
NONCE_RE = re.compile(r"(?:nonce)", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    if not OAUTH_CTX_RE.search(content):
        return []
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        loc = f"{rel}:{idx}"
        if IMPLICIT_RE.search(line):
            findings.append(Finding("OAUTH-IMPLICIT-FLOW", "Deprecated OAuth implicit flow (response_type=token/id_token) detected", "high", "potential", loc, "Implicit flow exposes tokens in browser URL fragments/history (RFC 9700).", "Migrate to Authorization Code flow with PKCE (S256).", "CWE-287", "high"))
        if TOKEN_IN_QUERY_RE.search(line):
            findings.append(Finding("OAUTH-TOKEN-IN-QUERY", "OAuth/OIDC token or secret read from URL query parameters", "high", "potential", loc, "Tokens in query strings leak via server logs, browser history, and Referer headers.", "Transmit tokens only in POST bodies or Authorization headers / HttpOnly cookies.", "CWE-598", "high"))
        if UNVERIFIED_ID_TOKEN_RE.search(line):
            findings.append(Finding("OAUTH-UNVERIFIED-ID-TOKEN", "OIDC id_token decoded without visible signature verification", "critical", "potential", loc, "Trusting unverified id_token claims allows account takeover via forged claims.", "Verify signature, `iss`, `aud`, `exp`, and `nonce` using the provider JWKS.", "CWE-347", "medium"))
        if LOG_TOKEN_RE.search(line):
            findings.append(Finding("OAUTH-TOKEN-LOGGED", "Potential logging of OAuth token, code, or client secret", "medium", "potential", loc, "Logging bearer credentials exposes accounts to log-aggregation readers.", "Redact tokens, codes, and client secrets before logging.", "CWE-532", "medium"))

    has_callback = bool(re.search(r"(?:callback|exchange_code|token_endpoint|authorization_code)", content, re.I))
    if has_callback and not STATE_CHECK_RE.search(content):
        findings.append(Finding("OAUTH-MISSING-STATE-CSRF", "OAuth callback module lacks visible `state` CSRF verification", "high", "potential", rel, "Missing `state` binding allows login CSRF / account-linking attacks (CWE-352).", "Generate CSPRNG `state` per auth request, bind to session, and verify in constant time on callback.", "CWE-352", "medium"))
    if has_callback and not PKCE_RE.search(content):
        findings.append(Finding("OAUTH-MISSING-PKCE", "OAuth code-flow module lacks visible PKCE (code_challenge/code_verifier)", "medium", "potential", rel, "Omitting PKCE weakens protection against authorization-code interception.", "Enable PKCE with `code_challenge_method=S256`.", "CWE-345", "medium"))
    if re.search(r"id_token", content, re.I) and not NONCE_RE.search(content):
        findings.append(Finding("OIDC-MISSING-NONCE", "OIDC id_token handler lacks visible `nonce` validation", "medium", "potential", rel, "Missing `nonce` validation weakens replay binding between auth request and ID token.", "Generate a session-bound `nonce` and verify it matches the verified ID token claim.", "CWE-294", "low"))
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
        limitations=["Static source scan only; framework-managed state/PKCE stores in separate files may trigger false positives."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit OAuth 2.0 / OIDC authorization-code handlers offline.")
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
