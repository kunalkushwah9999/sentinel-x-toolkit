#!/usr/bin/env python3
"""Static OIDC / JWKS client caching, clock-skew & claim-pinning auditor (CWE-347 / CWE-613).

Checks Python/JS/TS/Java/Go JWKS client configs (`jwks-rsa`, `PyJWKClient`, `jose`, `nimbus`):
- Excessive clock skew / `leeway` / `clockTolerance` (> 300 seconds)
- `cache: false` or `rateLimit: false` on remote JWKS client (key-fetch amplification / DoS!)
- `verify=False` / `rejectUnauthorized: false` fetching JWKS endpoint
- Missing `issuer` or `audience` pinning alongside JWKS verification

Usage example:
    python3 scripts/13_web_api_elite/oidc_jwks_rotation_and_cache_auditor.py --input ./auth --format json

Limitations & false-positive notes:
- Static regex scan only; verify upstream identity-provider settings separately.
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

TOOL_NAME = "oidc_jwks_rotation_and_cache_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".go", ".java"}
CTX_RE = re.compile(r"(?:jwks-rsa|jwksClient|PyJWKClient|createRemoteJWKSet|jwksUri|jwks_uri)", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    if not CTX_RE.search(content):
        return []
    findings: list[Finding] = []
    if re.search(r"\bcache\s*:\s*false\b", content, re.I):
        findings.append(Finding("JWKS-CACHE-DISABLED", "Remote JWKS client disables caching (cache: false)", "medium", "potential", rel, "Uncached JWKS fetches amplify load and let unknown `kid` values hammer the IdP (CWE-400).", "Enable bounded JWKS caching with TTL and rate limiting.", "CWE-400", "high"))
    if re.search(r"\brateLimit\s*:\s*false\b", content, re.I):
        findings.append(Finding("JWKS-RATELIMIT-DISABLED", "Remote JWKS client disables rate limiting", "medium", "potential", rel, "Without rate limiting, unknown `kid` lookups can cause IdP exhaustion.", "Enable `rateLimit: true` and `jwksRequestsPerMinute` cap.", "CWE-400", "high"))
    for m in re.finditer(r"\b(?:leeway|clockTolerance)\s*[:=]\s*(\d+)", content, re.I):
        secs = int(m.group(1))
        if secs > 300:
            findings.append(Finding("JWKS-EXCESSIVE-CLOCK-SKEW", f"Excessive JWT clock skew/leeway configured ({secs}s > 300s)", "medium", "potential", rel, "Large leeway values extend expired-token acceptance windows (CWE-613).", "Restrict clock skew tolerance to <= 60–300 seconds.", "CWE-613", "high"))
    if re.search(r"(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false)", content, re.I):
        findings.append(Finding("JWKS-TLS-VERIFY-OFF", "TLS verification disabled near JWKS/OIDC client", "critical", "potential", rel, "Disabling TLS validation when fetching JWKS lets MitM attackers substitute signing keys.", "Enforce strict TLS certificate verification on JWKS endpoints.", "CWE-295", "high"))
    if not re.search(r"\b(?:issuer|iss|audience|aud)\b", content, re.I):
        findings.append(Finding("JWKS-MISSING-ISS-AUD-PIN", "JWKS verification module lacks visible issuer/audience pinning", "medium", "potential", rel, "Unpinned `iss`/`aud` claims permit cross-tenant or cross-application token reuse.", "Explicitly pin expected `issuer` and `audience` during verification.", "CWE-287", "medium"))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static JWKS client config scan only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static OIDC/JWKS client caching, skew, and claim-pinning auditor.")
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
