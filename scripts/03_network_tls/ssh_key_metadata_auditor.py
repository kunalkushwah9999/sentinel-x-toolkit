#!/usr/bin/env python3
"""Audit OpenSSH public keys and `authorized_keys` files offline (pure stdlib wire parser).

Decodes OpenSSH RFC 4253 binary wire format inside Base64 key blobs to extract exact
key type, RSA modulus bit length, ECDSA curve, Ed25519 / FIDO2 `sk-*` type, and
SHA-256 fingerprint — while immediately flagging & redacting any accidentally pasted
private key blocks! Also checks `authorized_keys` restriction options.

Usage example:
    python3 scripts/03_network_tls/ssh_key_metadata_auditor.py --input authorized_keys --format json

Limitations & false-positive notes:
- Offline metadata inspection only; cannot detect whether a private key was leaked
  elsewhere or confirm key owner authorization.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import struct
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

TOOL_NAME = "ssh_key_metadata_auditor"
TOOL_VERSION = "0.1.0"

KEY_TYPES = {
    "ssh-rsa",
    "ssh-dss",
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
}


def _read_ssh_string(buf: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(buf):
        raise ValueError("Truncated SSH key wire data")
    length = struct.unpack(">I", buf[offset : offset + 4])[0]
    offset += 4
    if offset + length > len(buf):
        raise ValueError("Truncated SSH key field")
    return buf[offset : offset + length], offset + length


def parse_wire_key(b64_blob: str) -> dict[str, Any]:
    raw = base64.b64decode(b64_blob.encode("ascii"), validate=True)
    ktype_b, off = _read_ssh_string(raw, 0)
    ktype = ktype_b.decode("ascii")
    fp_b64 = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")
    meta: dict[str, Any] = {"wire_type": ktype, "fingerprint_sha256": f"SHA256:{fp_b64}", "bits": None}

    if ktype == "ssh-rsa":
        _e, off = _read_ssh_string(raw, off)
        n_bytes, _ = _read_ssh_string(raw, off)
        meta["bits"] = int.from_bytes(n_bytes, "big").bit_length()
    elif ktype == "ssh-dss":
        p_bytes, _ = _read_ssh_string(raw, off)
        meta["bits"] = int.from_bytes(p_bytes, "big").bit_length()
    elif ktype.startswith("ecdsa-sha2-nistp"):
        meta["bits"] = int(ktype.split("nistp", 1)[1])
    elif ktype in {"ssh-ed25519", "sk-ssh-ed25519@openssh.com"}:
        meta["bits"] = 256
    return meta


def _split_authorized_key_line(line: str) -> tuple[str, str, str, str]:
    """Return (options, key_type, key_b64, comment)."""
    in_quotes = False
    escaped = False
    tokens: list[str] = []
    cur: list[str] = []
    for ch in line:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_quotes:
            cur.append(ch)
            escaped = True
            continue
        if ch == '"':
            in_quotes = not in_quotes
            cur.append(ch)
            continue
        if ch.isspace() and not in_quotes:
            if cur:
                tokens.append("".join(cur))
                cur = []
            continue
        cur.append(ch)
    if cur:
        tokens.append("".join(cur))

    for idx, tok in enumerate(tokens):
        if tok in KEY_TYPES and idx + 1 < len(tokens):
            opts = " ".join(tokens[:idx])
            comment = " ".join(tokens[idx + 2 :])
            return opts, tok, tokens[idx + 1], comment
    raise ValueError("No supported OpenSSH key type found on line.")


def audit_ssh_keys(text: str, target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    parsed_keys: list[dict[str, Any]] = []
    seen_fps: set[str] = set()

    if "PRIVATE KEY-----" in text:
        findings.append(
            Finding(
                rule_id="SSHKEY-PRIVATE-KEY-FOUND",
                title="Private key material detected in public key / authorized_keys file",
                severity="critical",
                status="verified",
                target=target,
                description="Private SSH key header detected (content strictly redacted).",
                remediation="Remove the private key immediately and rotate the corresponding keypair.",
                cwe="CWE-321",
                confidence="high",
            )
        )

    for line_no, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#") or "PRIVATE KEY" in line:
            continue
        if line.startswith(("-----", "Proc-Type", "DEK-Info")):
            continue
        loc = f"{target}:{line_no}"
        try:
            opts, declared_type, blob, comment = _split_authorized_key_line(line)
            meta = parse_wire_key(blob)
        except Exception as exc:
            findings.append(
                Finding(
                    rule_id="SSHKEY-MALFORMED-ENTRY",
                    title="Malformed SSH key entry",
                    severity="info",
                    status="verified",
                    target=loc,
                    description=f"Could not parse line: {exc}",
                    remediation="Remove or correct the malformed key line.",
                    confidence="high",
                )
            )
            continue

        if meta["wire_type"] != declared_type:
            findings.append(
                Finding(
                    rule_id="SSHKEY-TYPE-MISMATCH",
                    title="Declared SSH key type does not match binary wire type",
                    severity="high",
                    status="verified",
                    target=loc,
                    description=f"Declared `{declared_type}` vs wire `{meta['wire_type']}`.",
                    remediation="Regenerate or remove the tampered key entry.",
                    cwe="CWE-20",
                    confidence="high",
                )
            )

        fp = meta["fingerprint_sha256"]
        if fp in seen_fps:
            findings.append(
                Finding(
                    rule_id="SSHKEY-DUPLICATE",
                    title=f"Duplicate SSH key fingerprint ({fp})",
                    severity="info",
                    status="verified",
                    target=loc,
                    description="Key appears multiple times in the file.",
                    remediation="Deduplicate entries to simplify revocation.",
                    confidence="high",
                )
            )
        seen_fps.add(fp)

        bits = meta["bits"]
        if meta["wire_type"] == "ssh-dss":
            findings.append(
                Finding(
                    rule_id="SSHKEY-DEPRECATED-DSA",
                    title="Deprecated DSA (ssh-dss) key detected",
                    severity="high",
                    status="verified",
                    target=loc,
                    description="OpenSSH deprecates DSA keys due to 1024-bit strength limits.",
                    remediation="Replace with `ssh-ed25519` or RSA >=3072 bits.",
                    cwe="CWE-327",
                    confidence="high",
                )
            )
        elif meta["wire_type"] == "ssh-rsa" and bits is not None:
            if bits < 2048:
                findings.append(
                    Finding(
                        rule_id="SSHKEY-WEAK-RSA",
                        title=f"Weak RSA SSH key size ({bits} bits)",
                        severity="high",
                        status="verified",
                        target=loc,
                        description="RSA keys smaller than 2048 bits fall below security baselines.",
                        remediation="Migrate to `ssh-ed25519` or RSA >=3072 bits.",
                        cwe="CWE-326",
                        confidence="high",
                    )
                )
            elif bits < 3072:
                findings.append(
                    Finding(
                        rule_id="SSHKEY-RSA-2048-INFO",
                        title=f"RSA key uses 2048 bits (consider upgrading to Ed25519/RSA-3072+)",
                        severity="info",
                        status="verified",
                        target=loc,
                        description="2048-bit RSA remains acceptable short-term but Ed25519 is preferred.",
                        remediation="Prefer `ssh-ed25519` when rotating keys.",
                        confidence="high",
                    )
                )

        if "command=" in opts.lower() and not any(r in opts.lower() for r in ("restrict", "no-port-forwarding")):
            findings.append(
                Finding(
                    rule_id="SSHKEY-FORCED-CMD-UNRESTRICTED",
                    title="Forced `command=` key lacks `restrict` or forwarding restrictions",
                    severity="medium",
                    status="potential",
                    target=loc,
                    description="Forced-command keys without `restrict` or `no-port-forwarding`/`no-pty` may allow unintended forwarding.",
                    remediation="Prefix forced-command entries with `restrict` (OpenSSH >=7.2) unless specific channels are needed.",
                    cwe="CWE-250",
                    confidence="high",
                )
            )

        parsed_keys.append(
            {
                "line": line_no,
                "type": meta["wire_type"],
                "bits": bits,
                "fingerprint_sha256": fp,
                "has_options": bool(opts),
                "has_from_restriction": "from=" in opts.lower(),
                "has_command_restriction": "command=" in opts.lower(),
                "comment": comment,
            }
        )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"key_count": len(parsed_keys), "keys": parsed_keys},
        limitations=[
            "Metadata audit only; does not inspect SSH server configuration (`sshd_config`).",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit OpenSSH public keys and authorized_keys metadata offline.")
    parser.add_argument("--input", required=True, help="Path to .pub or authorized_keys file.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Key file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        report = audit_ssh_keys(path.read_text(encoding="utf-8", errors="ignore"), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
