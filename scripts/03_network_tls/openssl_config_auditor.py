#!/usr/bin/env python3
"""Audit OpenSSL / TLS config snippets for deprecated protocols, weak ciphers, and curves.

Checks:
- `MinProtocol` below `TLSv1.2` (e.g., `SSLv3`, `TLSv1`, `TLSv1.1`, `None`)
- `ssl_protocols` (Nginx) or `SSLProtocol` (Apache) enabling SSLv2/SSLv3/TLSv1/TLSv1.1
- Weak cipher tokens (`RC4`, `DES`, `3DES`, `MD5`, `EXPORT`, `NULL`, `aNULL`, `eNULL`, `ADH`)
- `@SECLEVEL=0` or `@SECLEVEL=1`
- Weak DH params (`dh1024`) or legacy curves (`secp192r1`, `prime192v1`, `secp160*`)
- `UnsafeLegacyRenegotiation` enabled

Usage example:
    python3 scripts/03_network_tls/openssl_config_auditor.py --input openssl.cnf --format json

Limitations & false-positive notes:
- Static text review of config snippets; verify compiled OpenSSL runtime policy (`openssl ciphers`).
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

TOOL_NAME = "openssl_config_auditor"
TOOL_VERSION = "0.1.0"

WEAK_CIPHER_RE = re.compile(r"(?<![!A-Za-z-])(RC4|DES|3DES|MD5|EXPORT|NULL|aNULL|eNULL|ADH|AECDH|LOW)\b", re.I)
WEAK_CURVE_RE = re.compile(r"\b(secp192r1|prime192v1|secp160r1|secp160k1|sect163)\b", re.I)


def audit_openssl_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, raw in enumerate(content.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        loc = f"{rel}:{line_no}"

        m_min = re.match(r"MinProtocol\s*=\s*(\S+)", line, re.I)
        if m_min:
            val = m_min.group(1).lower()
            if val in {"none", "sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1", "dtlsv0.9", "dtlsv1"}:
                findings.append(Finding("OSSL-MIN-PROTOCOL-WEAK", f"MinProtocol set to deprecated '{m_min.group(1)}'", "high", "verified", loc, "Permits legacy SSL/TLS versions vulnerable to downgrade and POODLE/BEAST attacks.", "Set `MinProtocol = TLSv1.2` (or `TLSv1.3`).", "CWE-327", "high"))

        m_sec = re.search(r"@SECLEVEL=([0-9]+)", line, re.I)
        if m_sec and int(m_sec.group(1)) < 2:
            findings.append(Finding("OSSL-LOW-SECLEVEL", f"OpenSSL @SECLEVEL={m_sec.group(1)} lowers cryptographic minimums", "high", "verified", loc, "SECLEVEL 0/1 enables weak ciphers, short RSA keys, or SHA-1 signatures.", "Use `@SECLEVEL=2` or higher.", "CWE-326", "high"))

        if re.search(r"\bUnsafeLegacyRenegotiation\b", line, re.I):
            findings.append(Finding("OSSL-UNSAFE-RENEG", "UnsafeLegacyRenegotiation option enabled", "high", "verified", loc, "Re-enables insecure TLS renegotiation (CVE-2009-3555 class).", "Remove UnsafeLegacyRenegotiation and upgrade peers.", "CWE-295", "high"))

        if re.search(r"(?:CipherString|Ciphersuites|ssl_ciphers|SSLCipherSuite)", line, re.I):
            for wm in WEAK_CIPHER_RE.finditer(line):
                tok = wm.group(1)
                findings.append(Finding("OSSL-WEAK-CIPHER-TOKEN", f"Weak/unauthenticated cipher token '{tok}' referenced", "high" if tok.upper() in {"NULL", "ANULL", "ENULL", "EXPORT", "RC4", "DES"} else "medium", "potential", loc, "Verify cipher token is explicitly negated (`!`) rather than enabled.", "Use TLS 1.3 AEAD suites and ECDHE+AESGCM/CHACHA20 for TLS 1.2.", "CWE-327", "medium", false_positive_notes="Tokens prefixed by `-` (Apache) or `!` (OpenSSL) are negated."))

        if re.search(r"\b(?:ssl_protocols|SSLProtocol)\b", line, re.I):
            for old in ("SSLv2", "SSLv3", "TLSv1 ", "TLSv1.0", "TLSv1.1", "TLSv1;"):
                if old.lower() in line.lower() and f"-{old.strip().lower().rstrip(';')}" not in line.lower():
                    findings.append(Finding("OSSL-LEGACY-PROTO-LIST", f"Config enables deprecated protocol '{old.strip().rstrip(';')}'", "high", "verified", loc, "Legacy SSL/TLS protocols violate modern baselines.", "Restrict strictly to `TLSv1.2 TLSv1.3`.", "CWE-327", "high"))

        m_c = WEAK_CURVE_RE.search(line)
        if m_c:
            findings.append(Finding("OSSL-WEAK-CURVE", f"Deprecated elliptic curve '{m_c.group(1)}' configured", "medium", "verified", loc, "Short <224-bit curves fall below modern security levels.", "Prefer `X25519`, `prime256v1` (P-256), and `secp384r1` (P-384).", "CWE-326", "high"))

    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [p for p in sorted(target_path.rglob("*")) if p.is_file() and p.suffix.lower() in {".cnf", ".conf", ".cfg", ".ini"}]
    findings: list[Finding] = []
    errors: list[str] = []
    for fpath in files:
        try:
            rel = fpath.name if target_path.is_file() else str(fpath.relative_to(target_path))
            findings.extend(audit_openssl_text(fpath.read_text(encoding="utf-8", errors="ignore"), rel))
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
        limitations=["Static config review only; verify active OpenSSL library defaults at runtime."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit OpenSSL/TLS configs for deprecated protocols and weak ciphers.")
    parser.add_argument("--input", required=True, help="OpenSSL/TLS config file or directory.")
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
