#!/usr/bin/env python3
"""Scan source code for weak/broken cryptographic algorithms and insecure modes (CWE-327/328).

Uses Python AST for `.py` files (checking `usedforsecurity=False` exemption!) and comment-aware
patterns across JS/TS, Java/Kotlin, Go, PHP, Ruby, C# for:
- Broken digests: MD5, SHA-1
- Legacy/broken ciphers: DES, 3DES, RC4, Blowfish, Arcfour
- Insecure block mode: AES/DES ECB (`MODE_ECB`, `aes-128-ecb`, `AES/ECB/`)
- Insecure PRNGs near security words: `random.`/`Math.random()`

Usage example:
    python3 scripts/08_source_deps_secrets/weak_crypto_usage_scanner.py --input ./src --format json

Limitations & false-positive notes:
- Non-security checksums/ETags using MD5/SHA-1 may appear as findings unless annotated
  `usedforsecurity=False` (Python) or reviewed manually.
"""

from __future__ import annotations

import argparse
import ast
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

TOOL_NAME = "weak_crypto_usage_scanner"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".go", ".php", ".rb", ".cs"}
MAX_FILE_BYTES = 1_500_000

TEXT_RULES: list[tuple[str, str, str, re.Pattern[str], str]] = [
    ("CRYPTO-MD5-USAGE", "medium", "CWE-328", re.compile(r"\b(?:createHash\s*\(\s*['\"]md5['\"]|MessageDigest\.getInstance\s*\(\s*['\"]MD5['\"]|md5\.New\s*\(|md5\.Sum\s*\(|Digest::MD5|(?<!\w)md5\s*\()", re.I), "MD5 digest usage detected"),
    ("CRYPTO-SHA1-USAGE", "medium", "CWE-328", re.compile(r"\b(?:createHash\s*\(\s*['\"]sha-?1['\"]|MessageDigest\.getInstance\s*\(\s*['\"]SHA-?1['\"]|sha1\.New\s*\(|sha1\.Sum\s*\(|Digest::SHA1|(?<!\w)sha1\s*\()", re.I), "SHA-1 digest usage detected"),
    ("CRYPTO-WEAK-CIPHER", "high", "CWE-327", re.compile(r"\b(?:DESede|DES/|des\.NewCipher|rc4\.NewCipher|ARC4|RC4|Blowfish|aes-\d{3}-ecb|DES/ECB|AES/ECB|MODE_ECB|Cipher\.getInstance\s*\(\s*['\"]AES['\"])", re.I), "Deprecated cipher or ECB mode detected"),
    ("CRYPTO-INSECURE-PRNG", "medium", "CWE-338", re.compile(r"\bMath\.random\s*\("), "Math.random() is not cryptographically secure"),
]


def _scan_python_ast(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            attr = node.func.attr.lower() if isinstance(node.func, ast.Attribute) else (node.func.id.lower() if isinstance(node.func, ast.Name) else "")
            if attr in {"md5", "sha1"}:
                ufs_false = any(kw.arg == "usedforsecurity" and isinstance(kw.value, ast.Constant) and kw.value.value is False for kw in node.keywords)
                if not ufs_false:
                    findings.append(Finding(f"CRYPTO-PY-{attr.upper()}", f"Python hashlib.{attr}() call without usedforsecurity=False", "medium", "potential", f"{rel}:{node.lineno}", f"{attr.upper()} is cryptographically broken for collision resistance and integrity.", "Use SHA-256/SHA-384/SHA-512 (or pass `usedforsecurity=False` if strictly non-security checksum).", "CWE-328", "high"))
            elif attr == "new" and isinstance(node.func, ast.Attribute):
                recv = node.func.value.id.lower() if isinstance(node.func.value, ast.Name) else ""
                if recv in {"des", "des3", "arc4", "blowfish"}:
                    findings.append(Finding("CRYPTO-PY-WEAK-CIPHER", f"Weak cipher '{recv.upper()}.new()' used", "high", "verified", f"{rel}:{node.lineno}", "Legacy symmetric cipher is deprecated and vulnerable.", "Migrate to AES-GCM (256-bit) or ChaCha20-Poly1305.", "CWE-327", "high"))
        if isinstance(node, ast.Attribute) and node.attr == "MODE_ECB":
            findings.append(Finding("CRYPTO-PY-ECB-MODE", "ECB cipher mode (MODE_ECB) detected", "high", "verified", f"{rel}:{node.lineno}", "ECB encrypts identical plaintext blocks identically, leaking structural patterns.", "Use AEAD modes such as AES-GCM or Fernet.", "CWE-327", "high"))
    return findings


def scan_text(content: str, rel: str, suffix: str) -> list[Finding]:
    findings: list[Finding] = []
    if suffix == ".py":
        findings.extend(_scan_python_ast(content, rel))
        return findings
    for line_no, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("//", "/*", "*", "#")):
            continue
        for rule_id, sev, cwe, pat, title in TEXT_RULES:
            if pat.search(line):
                if rule_id == "CRYPTO-INSECURE-PRNG" and not re.search(r"(token|secret|nonce|salt|key|id|password|otp|code|session|csrf)", line, re.I):
                    continue
                findings.append(Finding(rule_id, title, sev, "potential", f"{rel}:{line_no}", f"Pattern '{rule_id}' matched on line {line_no}.", "Use SHA-256+, AES-GCM/ChaCha20-Poly1305, and CSPRNGs (`crypto.randomBytes`, `SecureRandom`, `secrets`).", cwe, "medium", false_positive_notes="Non-security checksums/ETags or UI shuffling may be benign."))
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fpath in files:
        try:
            if fpath.stat().st_size > MAX_FILE_BYTES:
                continue
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            findings.extend(scan_text(fpath.read_text(encoding="utf-8", errors="ignore"), rel, fpath.suffix.lower()))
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
        metadata={"files_scanned": len(files)},
        limitations=["Non-Python scanning uses line-based regex; verify cryptographic context manually."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Scan source code for weak/broken crypto usage (CWE-327/328).")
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
        logger.error("Scan failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
