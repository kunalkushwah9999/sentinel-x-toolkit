#!/usr/bin/env python3
"""Audit exported DKIM DNS TXT public key records (`v=DKIM1; k=rsa; p=...`) offline.

Decodes Base64 SubjectPublicKeyInfo DER keys (via `cryptography` when installed, with graceful
length-based fallback) to check:
- Exact RSA key size (<1024 bits: critical/broken; 1024–2047 bits: medium/upgrade to 2048!)
- Ed25519 key type support
- Empty `p=` (revoked selector — note informational/verify selector removed from signing rotation)
- `t=y` testing mode flag (weakens enforcement expectations)
- `s=` service restriction (`s=email` recommended) and `h=` weak hash algorithms (`sha1`)
- Malformed Base64 or missing `v=DKIM1` / `p=` tags

Usage example:
    python3 scripts/01_passive_recon/dkim_selector_auditor.py --input dkim_records.json --format json

Limitations & false-positive notes:
- Offline review of exported DKIM records only; zero DNS queries performed.
- Revoked (`p=`) records are intentional RFC 6376 tombstones to retire old selectors.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import sys
from pathlib import Path
from typing import Any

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

TOOL_NAME = "dkim_selector_auditor"
TOOL_VERSION = "0.1.0"


def _parse_tags(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.strip().strip('"').split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        tags[k.strip().lower()] = v.strip()
    return tags


def _inspect_rsa_bits(der: bytes) -> tuple[str, int | None]:
    try:
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        from cryptography.hazmat.primitives.asymmetric import rsa, ed25519

        key = load_der_public_key(der)
        if isinstance(key, rsa.RSAPublicKey):
            return "rsa", key.key_size
        if isinstance(key, ed25519.Ed25519PublicKey):
            return "ed25519", 256
        return type(key).__name__, None
    except ImportError:
        # Rough fallback if cryptography is absent: SPKI overhead ~24-38 bytes for RSA
        if len(der) >= 270:
            return "rsa", 2048
        if len(der) >= 140:
            return "rsa", 1024
        if len(der) == 44:
            return "ed25519", 256
        return "unknown", None


def _load_records(path: Path) -> list[tuple[str, str]]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        if isinstance(data, dict):
            return [(str(k), str(v)) for k, v in data.items()]
        if isinstance(data, list):
            out: list[tuple[str, str]] = []
            for idx, item in enumerate(data, 1):
                if isinstance(item, dict):
                    out.append((str(item.get("selector") or item.get("name") or f"rec-{idx}"), str(item.get("record") or item.get("value") or "")))
            return out
        raise ValueError("JSON must be an object mapping selector -> TXT record or list of objects.")
    records: list[tuple[str, str]] = []
    for idx, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "\t" in s:
            sel, val = s.split("\t", 1)
            records.append((sel.strip(), val.strip()))
        else:
            records.append((f"record-{idx}", s))
    return records


def audit_dkim(records: list[tuple[str, str]], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    key_summary: list[dict[str, Any]] = []

    for selector, raw in records:
        tags = _parse_tags(raw)
        if tags.get("v", "").upper() != "DKIM1":
            findings.append(Finding("DKIM-MISSING-VERSION", f"Selector '{selector}' omits v=DKIM1 tag", "low", "verified", selector, "RFC 6376 recommends `v=DKIM1` as the first tag.", "Prefix DKIM record with `v=DKIM1;`.", "CWE-295", "high"))
        if "p" not in tags:
            findings.append(Finding("DKIM-MISSING-KEY", f"Selector '{selector}' missing required 'p=' tag", "medium", "verified", selector, "DKIM records without `p=` cannot be validated.", "Publish a valid Base64 public key or empty `p=` to revoke.", "CWE-295", "high"))
            continue

        pkey_b64 = "".join(tags["p"].split())
        if pkey_b64 == "":
            key_summary.append({"selector": selector, "status": "revoked"})
            findings.append(Finding("DKIM-REVOKED-SELECTOR", f"Selector '{selector}' is revoked (empty p=)", "info", "informational", selector, "Empty `p=` marks this selector revoked per RFC 6376.", "Confirm no active mail sender still signs with this selector.", "CWE-295", "high"))
            continue

        ktype_declared = tags.get("k", "rsa").lower()
        if ktype_declared == "ed25519":
            try:
                raw_k = base64.b64decode(pkey_b64, validate=True)
                key_summary.append({"selector": selector, "key_type": "ed25519", "key_bytes": len(raw_k)})
                if len(raw_k) != 32:
                    findings.append(Finding("DKIM-INVALID-ED25519", f"Selector '{selector}' Ed25519 key length is {len(raw_k)} bytes (expected 32)", "medium", "verified", selector, "Malformed Ed25519 DKIM public key breaks verification.", "Regenerate a valid 32-byte raw Ed25519 key.", "CWE-327", "high"))
            except binascii.Error:
                findings.append(Finding("DKIM-INVALID-BASE64", f"Selector '{selector}' has invalid Base64 in 'p='", "high", "verified", selector, "Receivers cannot parse malformed DKIM key.", "Fix Base64 encoding without stray spaces or quotes.", "CWE-20", "high"))
        else:
            try:
                der = base64.b64decode(pkey_b64, validate=True)
                ktype, bits = _inspect_rsa_bits(der)
                key_summary.append({"selector": selector, "key_type": ktype, "key_bits": bits})
                if ktype == "rsa" and bits is not None:
                    if bits < 1024:
                        findings.append(Finding("DKIM-RSA-CRITICAL-WEAK", f"Selector '{selector}' uses weak {bits}-bit RSA key", "critical", "verified", selector, "Sub-1024-bit RSA keys are factorable and allow email signature forgery.", "Rotate immediately to RSA-2048+ (or Ed25519 dual-signing).", "CWE-326", "high", evidence={"bits": bits}))
                    elif bits < 2048:
                        findings.append(Finding("DKIM-RSA-UNDER-2048", f"Selector '{selector}' uses {bits}-bit RSA key (< 2048 recommended)", "medium", "verified", selector, "1024-bit RSA keys fall short of modern email-security baselines.", "Rotate selector to a 2048-bit RSA key.", "CWE-326", "high", evidence={"bits": bits}))
            except (binascii.Error, ValueError):
                findings.append(Finding("DKIM-INVALID-KEY-DER", f"Selector '{selector}' public key is malformed Base64/DER", "high", "verified", selector, "Public key could not be decoded as valid SubjectPublicKeyInfo.", "Re-export and republish the public key record.", "CWE-20", "high"))

        flags = [f.strip().lower() for f in tags.get("t", "").split(":") if f.strip()]
        if "y" in flags:
            findings.append(Finding("DKIM-TEST-MODE", f"Selector '{selector}' has testing mode enabled (t=y)", "low", "verified", selector, "Testing mode tells receivers not to treat DKIM failures strictly.", "Remove `t=y` once deployment testing finishes.", "CWE-489", "high"))

        hashes = [h.strip().lower() for h in tags.get("h", "").split(":") if h.strip()]
        if "sha1" in hashes:
            findings.append(Finding("DKIM-SHA1-HASH", f"Selector '{selector}' permits SHA-1 hash algorithm (h=sha1)", "medium", "verified", selector, "SHA-1 is deprecated for DKIM signatures (RFC 8301).", "Restrict `h=` to `sha256` (or omit to allow default SHA-256).", "CWE-328", "high"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"selectors_checked": len(records), "keys": key_summary},
        limitations=["Offline record inspection only; zero DNS queries performed."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit exported DKIM DNS TXT public key records offline.")
    parser.add_argument("--input", required=True, help="JSON or TXT file of DKIM selector records.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = audit_dkim(_load_records(path), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
