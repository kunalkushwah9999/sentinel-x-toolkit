#!/usr/bin/env python3
"""Static JWT/JWK algorithm-confusion & key-type pinning auditor (CWE-347 / CWE-327).

Detects subtle JWT/JWKS verification misconfigurations (zero forging/cracking!):
- Mixing asymmetric (`RS*`/`ES*`/`PS*`/`EdDSA`) AND symmetric (`HS*`) in the same `algorithms=[...]` allowlist
- Passing a public-key variable (`public_key`, `pub_key`, `PUBLIC_KEY`) into `HS256`/`HS384`/`HS512` verify config
- Fetching remote JWKS URLs directly from untrusted JWT header `jku`/`x5u` fields
- Accepting embedded `jwk` header material for signature verification

Usage example:
    python3 scripts/13_web_api_elite/jwt_jwk_confusion_config_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static source check only; runtime JWKS caching/key-rotation behavior requires separate review.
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

TOOL_NAME = "jwt_jwk_confusion_config_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".go", ".java", ".php", ".rb"}

ALG_LIST_RE = re.compile(r"""algorithms\s*[:=]\s*\[([^\]]+)\]""", re.I)
PUB_HS_RE = re.compile(r"""(?:public_?key|pub_?key|publicKey)[^\n]{0,80}['"]HS(?:256|384|512)['"]""", re.I)
REMOTE_JKU_RE = re.compile(r"""(?:fetch|get|axios\.get|requests\.get)\s*\([^;\n]*(?:jku|x5u)""", re.I)
EMBEDDED_JWK_RE = re.compile(r"""(?:importJWK|from_jwk|JWK\.from_json)\s*\([^;\n]*header""", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        loc = f"{rel}:{idx}"
        m = ALG_LIST_RE.search(line)
        if m:
            algs = m.group(1).upper()
            has_asym = bool(re.search(r"\b(?:RS|ES|PS)\d{3}\b|EDDSA", algs))
            has_sym = bool(re.search(r"\bHS\d{3}\b", algs))
            if has_asym and has_sym:
                findings.append(Finding("JWT-MIXED-ASYM-SYM-ALGS", "JWT verifier mixes asymmetric (RS/ES/PS/EdDSA) and symmetric (HS*) algorithms", "high", "potential", loc, "Permitting both RS* and HS* in one verify call risks algorithm-confusion bugs if keys are misused (CWE-347).", "Pin exactly one expected algorithm family (prefer asymmetric `RS256`/`ES256`/`EdDSA`).", "CWE-347", "high"))
        if PUB_HS_RE.search(line):
            findings.append(Finding("JWT-PUBKEY-WITH-HS-ALG", "Public-key variable appears paired with HMAC HS* algorithm", "critical", "potential", loc, "Verifying HMAC JWTs with a public key allows anyone knowing the public key to forge tokens.", "Never mix HMAC algorithms with asymmetric public keys.", "CWE-347", "high"))
        if REMOTE_JKU_RE.search(line):
            findings.append(Finding("JWT-UNTRUSTED-JKU-FETCH", "Remote HTTP fetch driven by JWT jku/x5u header", "critical", "potential", loc, "Fetching arbitrary `jku`/`x5u` URLs risks both SSRF and forged-key signature bypass.", "Load JWKS strictly from a hardcoded trusted issuer configuration URL.", "CWE-347", "high"))
        if EMBEDDED_JWK_RE.search(line):
            findings.append(Finding("JWT-EMBEDDED-HEADER-JWK", "Verifier imports embedded JWK directly from untrusted JWT header", "critical", "potential", loc, "Trusting keys supplied inside the token header completely defeats signature integrity.", "Ignore token-embedded `jwk` fields; resolve keys solely by allowlisted server JWKS.", "CWE-347", "high"))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Defensive source check only; zero JWT forging or cracking included."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static JWT/JWK algorithm-confusion and key-pinning auditor.")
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
