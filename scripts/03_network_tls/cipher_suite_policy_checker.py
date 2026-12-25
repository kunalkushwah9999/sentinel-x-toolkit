#!/usr/bin/env python3
"""Grade TLS cipher suite lists offline against modern cryptographic baselines.

Accepts OpenSSL colon-separated strings (`--ciphers`) or line/JSON files (`--input`).

Usage example:
    python3 scripts/03_network_tls/cipher_suite_policy_checker.py \
        --ciphers "TLS_AES_256_GCM_SHA384:ECDHE-RSA-AES128-SHA:RC4-SHA" --format json

Limitations & false-positive notes:
- Offline policy grading only; does not probe live TLS endpoints.
- Recognizes common IANA (`TLS_*`) and OpenSSL cipher naming conventions.
"""

from __future__ import annotations

import argparse
import json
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

TOOL_NAME = "cipher_suite_policy_checker"
TOOL_VERSION = "0.1.0"

TLS13_STRONG = {
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
}


def grade_cipher(name: str) -> tuple[str, str, str | None]:
    """Return (grade, reason, cwe_or_none)."""
    u = name.strip().upper()
    if not u:
        return ("unknown", "empty", None)
    if u in TLS13_STRONG:
        return ("strong", "TLS 1.3 AEAD suite with PFS", None)
    if "NULL" in u or "ANON" in u or "ADH" in u or "AECDH" in u:
        return ("critical", "No encryption or anonymous unauthenticated key exchange", "CWE-327")
    if "EXPORT" in u or "EXP-" in u:
        return ("critical", "Deprecated export-grade cryptography", "CWE-327")
    if "RC4" in u:
        return ("high", "RC4 stream cipher is broken", "CWE-327")
    if "3DES" in u or "DES-CBC3" in u or re.search(r"(^|[-_])DES([-_]|$)", u):
        return ("high", "DES/3DES cipher is deprecated", "CWE-327")
    if "MD5" in u:
        return ("high", "MD5 MAC is broken", "CWE-327")
    has_aead = "GCM" in u or "CHACHA20" in u or "POLY1305" in u or "CCM" in u
    has_pfs = "ECDHE" in u or "DHE" in u
    if u.endswith("_SHA") or u.endswith("-SHA") or ("CBC" in u):
        return ("weak", "CBC/SHA-1 legacy suite; prefer AEAD (GCM/ChaCha20-Poly1305)", "CWE-327")
    if has_aead and has_pfs:
        return ("strong", "AEAD cipher with Forward Secrecy", None)
    if has_aead and not has_pfs:
        return ("weak", "Missing Forward Secrecy (no ECDHE/DHE key exchange)", "CWE-326")
    return ("review", "Unclassified cipher suite; verify manually", None)


def parse_ciphers_input(raw: str) -> list[str]:
    stripped = raw.strip()
    if stripped.startswith("["):
        data = json.loads(stripped)
        if not isinstance(data, list):
            raise ValueError("JSON cipher list must be an array.")
        return [str(x).strip() for x in data if str(x).strip()]
    if ":" in stripped and "\n" not in stripped:
        return [c.strip() for c in stripped.split(":") if c.strip()]
    out: list[str] = []
    for line in stripped.splitlines():
        item = line.strip()
        if not item or item.startswith("#"):
            continue
        out.append(item)
    return out


def audit_ciphers(ciphers: list[str], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    grades: dict[str, str] = {}

    for cipher in ciphers:
        grade, reason, cwe = grade_cipher(cipher)
        grades[cipher] = grade
        if grade == "strong":
            continue
        sev_map = {"critical": "critical", "high": "high", "weak": "medium", "review": "info", "unknown": "info"}
        findings.append(
            Finding(
                rule_id=f"TLS-CIPHER-{grade.upper()}",
                title=f"Cipher suite '{cipher}' graded {grade}",
                severity=sev_map.get(grade, "info"),
                status="verified" if grade in {"critical", "high", "weak"} else "potential",
                target=target,
                description=reason,
                remediation="Restrict server cipher suites to TLS 1.3 AEAD suites and TLS 1.2 ECDHE+GCM/ChaCha20-Poly1305.",
                cwe=cwe,
                confidence="high" if grade != "review" else "low",
            )
        )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"cipher_count": len(ciphers), "grades": grades},
        limitations=[
            "Offline naming-based grading only; verify server preference order separately.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Grade TLS cipher suite lists offline.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--ciphers", help="Colon-separated cipher list string.")
    group.add_argument("--input", help="File with one cipher per line or JSON array.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    try:
        if args.input:
            path = Path(args.input)
            if not path.is_file():
                logger.error("Input file not found: %s", path)
                return EXIT_INPUT_ERROR
            ciphers = parse_ciphers_input(path.read_text(encoding="utf-8"))
            target = str(path)
        else:
            ciphers = parse_ciphers_input(args.ciphers)
            target = "inline-ciphers"
        if not ciphers:
            raise ValueError("No cipher suites found in input.")
        report = audit_ciphers(ciphers, target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid cipher input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
