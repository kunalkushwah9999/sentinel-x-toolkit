#!/usr/bin/env python3
"""Static signed-link / magic-link / HMAC redirect auditor (CWE-345 / CWE-601 / CWE-208).

Checks Python/JS/TS/PHP/Go signed-URL and magic-link handlers:
- Weak hash algorithms (`md5`, `sha1`) used to sign URLs or redirect links
- Non-constant-time signature comparison (`==`/`===`)
- Missing expiration timestamp (`exp`, `expires`, `ttl`, `max_age`)
- Using `sha256(url + secret)` naive concatenation instead of HMAC-SHA256 (length-extension risk!)

Usage example:
    python3 scripts/13_web_api_elite/signed_link_hmac_redirect_auditor.py --input ./src --format json

Limitations & false-positive notes:
- Static heuristics inspect files referencing signed-link/magic-link keywords.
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

TOOL_NAME = "signed_link_hmac_redirect_auditor"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".php", ".go", ".rb"}
CTX_RE = re.compile(r"(?:signed_?url|signed_?link|magic_?link|sign_?redirect|verify_?link|url_?sig)", re.I)


def scan_text(content: str, rel: str) -> list[Finding]:
    if not (CTX_RE.search(content) or CTX_RE.search(rel)):
        return []
    findings: list[Finding] = []
    if re.search(r"\b(?:md5|sha1)\s*\(", content, re.I):
        findings.append(Finding("SIGNEDLINK-WEAK-HASH", "Signed link/redirect uses weak MD5/SHA-1 digest", "high", "potential", rel, "MD5/SHA-1 digests weaken integrity guarantees for signed links.", "Use `HMAC-SHA256` over canonicalized URL + expiry + scope.", "CWE-327", "high"))
    if re.search(r"\bsig(?:nature)?\s*(?:===?|!==?)\s*", content, re.I) and not re.search(r"(?:compare_digest|timingSafeEqual|hash_equals|hmac\.Equal)", content):
        findings.append(Finding("SIGNEDLINK-NON-CONST-COMPARE", "Signed-link signature compared without constant-time helper", "medium", "potential", rel, "Timing-unsafe equality risks signature oracle leaks (CWE-208).", "Use `hmac.compare_digest()` / `crypto.timingSafeEqual()`.", "CWE-208", "high"))
    if not re.search(r"(?:expir|\bexp\b|\bttl\b|max_age)", content, re.I):
        findings.append(Finding("SIGNEDLINK-NO-EXPIRY", "Signed-link module lacks visible expiration timestamp check", "medium", "potential", rel, "Non-expiring signed links stay valid indefinitely if leaked.", "Bind short expiry timestamps into the HMAC message and verify freshness.", "CWE-613", "medium"))
    if re.search(r"sha256\s*\([^)]*(?:secret|key)", content, re.I) and "hmac" not in content.lower():
        findings.append(Finding("SIGNEDLINK-NAIVE-HASH-MAC", "Signed link appears to hash secret+data directly instead of using HMAC", "medium", "potential", rel, "Plain `SHA256(secret + data)` is susceptible to length-extension attacks (CWE-345).", "Switch to proper `HMAC-SHA256`.", "CWE-345", "medium"))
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
    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-static", str(target_path), started, utc_now_iso(), findings, {"files_scanned": len(files)}, ["Static signed-link audit only."], errors)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static signed-link and HMAC redirect auditor.")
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
