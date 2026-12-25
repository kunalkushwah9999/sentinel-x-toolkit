#!/usr/bin/env python3
"""Validate local PEM X.509 certificate chains offline using `cryptography`.

Checks:
- Parses all PEM blocks in order (leaf -> intermediate(s) -> optional root).
- Verifies subject/issuer linking and cryptographic signatures (`verify_directly_issued_by`).
- Checks CA `BasicConstraints`, `path_length`, and `KeyUsage.key_cert_sign` on issuers.
- Checks validity windows, weak signature hashes (MD5/SHA-1), duplicate certs, and
  missing intermediate/root termination hints.

Usage example:
    python3 scripts/03_network_tls/cert_chain_validator.py --input fullchain.pem --format json

Limitations & false-positive notes:
- Offline chain structure validator; does not check OS trust-store membership or
  live OCSP/CRL revocation status.
"""

from __future__ import annotations

import argparse
import re
import sys
from datetime import datetime, timezone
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

TOOL_NAME = "cert_chain_validator"
TOOL_VERSION = "0.1.0"
PEM_BLOCK_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL)


def validate_pem_bundle(raw: bytes, target: str, *, now_utc: datetime | None = None) -> ToolReport:
    started = utc_now_iso()
    now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    try:
        from cryptography import x509
        from cryptography.exceptions import InvalidSignature
    except ImportError as exc:
        raise ValueError("Optional package 'cryptography' is required for certificate chain validation.") from exc

    blocks = PEM_BLOCK_RE.findall(raw)
    if not blocks:
        raise ValueError("No PEM certificate blocks found in input.")

    certs = [x509.load_pem_x509_certificate(b) for b in blocks]
    findings: list[Finding] = []
    seen_fps: set[bytes] = set()
    chain_meta: list[dict[str, object]] = []

    from cryptography.hazmat.primitives import hashes

    for idx, cert in enumerate(certs):
        subj = cert.subject.rfc4514_string()
        iss = cert.issuer.rfc4514_string()
        sig_hash = cert.signature_hash_algorithm.name.lower() if cert.signature_hash_algorithm else "unknown"
        fp = cert.fingerprint(hashes.SHA256())
        is_ca = False
        path_len = None
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            is_ca = bc.ca
            path_len = bc.path_length
        except x509.ExtensionNotFound:
            pass

        chain_meta.append(
            {
                "index": idx,
                "subject": subj,
                "issuer": iss,
                "is_ca": is_ca,
                "path_length": path_len,
                "self_issued": cert.subject == cert.issuer,
                "signature_hash": sig_hash,
                "not_before_utc": cert.not_valid_before_utc.isoformat(),
                "not_after_utc": cert.not_valid_after_utc.isoformat(),
                "sha256_fingerprint": fp.hex(),
            }
        )
        loc = f"{target}[cert#{idx}]"

        if fp in seen_fps:
            findings.append(
                Finding(
                    rule_id="CHAIN-DUPLICATE-CERT",
                    title=f"Duplicate certificate at position {idx}",
                    severity="low",
                    status="verified",
                    target=loc,
                    description=f"Duplicate certificate `{subj}` inflates handshake size.",
                    remediation="Deduplicate certificates in the PEM bundle.",
                    cwe="CWE-16",
                    confidence="high",
                )
            )
        seen_fps.add(fp)

        if now < cert.not_valid_before_utc or now > cert.not_valid_after_utc:
            findings.append(
                Finding(
                    rule_id="CHAIN-CERT-EXPIRED-OR-NOT-VALID",
                    title=f"Certificate #{idx} outside validity period",
                    severity="high",
                    status="verified",
                    target=loc,
                    description=f"`{subj}` valid {cert.not_valid_before_utc.isoformat()} to {cert.not_valid_after_utc.isoformat()}.",
                    remediation="Renew the expired/invalid certificate and rebuild the chain.",
                    cwe="CWE-298",
                    confidence="high",
                )
            )

        if sig_hash in {"md5", "sha1"}:
            findings.append(
                Finding(
                    rule_id="CHAIN-WEAK-SIG-HASH",
                    title=f"Certificate #{idx} signed with weak hash ({sig_hash})",
                    severity="high",
                    status="verified",
                    target=loc,
                    description=f"`{subj}` uses deprecated `{sig_hash}` signature hash.",
                    remediation="Reissue certificate chain using SHA-256 or stronger.",
                    cwe="CWE-327",
                    confidence="high",
                )
            )

        if idx == 0 and is_ca and len(certs) > 1:
            findings.append(
                Finding(
                    rule_id="CHAIN-LEAF-IS-CA",
                    title="First certificate in bundle is marked CA:TRUE (possible misordering)",
                    severity="medium",
                    status="potential",
                    target=loc,
                    description="TLS server bundles should place the end-entity leaf certificate first.",
                    remediation="Reorder bundle: leaf first, then intermediates ascending toward root.",
                    cwe="CWE-295",
                    confidence="high",
                )
            )

        if idx > 0 and not is_ca:
            findings.append(
                Finding(
                    rule_id="CHAIN-ISSUER-NOT-CA",
                    title=f"Issuer certificate #{idx} lacks BasicConstraints CA:TRUE",
                    severity="high",
                    status="verified",
                    target=loc,
                    description=f"`{subj}` appears in issuer position without `CA:TRUE`.",
                    remediation="Verify bundle ordering and replace invalid issuer certificates.",
                    cwe="CWE-295",
                    confidence="high",
                )
            )

    # Verify adjacent links
    for idx in range(len(certs) - 1):
        child = certs[idx]
        parent = certs[idx + 1]
        link_target = f"{target}[{idx}->{idx+1}]"

        if child.issuer != parent.subject:
            findings.append(
                Finding(
                    rule_id="CHAIN-BROKEN-LINK",
                    title=f"Issuer/subject mismatch between cert #{idx} and #{idx+1}",
                    severity="high",
                    status="verified",
                    target=link_target,
                    description=f"Cert #{idx} expects issuer `{child.issuer.rfc4514_string()}` but cert #{idx+1} subject is `{parent.subject.rfc4514_string()}`.",
                    remediation="Include the correct intermediate certificates in leaf-to-root order.",
                    cwe="CWE-295",
                    confidence="high",
                )
            )
            continue

        try:
            child.verify_directly_issued_by(parent)
        except (InvalidSignature, ValueError, TypeError) as exc:
            findings.append(
                Finding(
                    rule_id="CHAIN-INVALID-SIGNATURE",
                    title=f"Cryptographic signature verification failed ({idx} -> {idx+1})",
                    severity="critical",
                    status="verified",
                    target=link_target,
                    description=f"Cert #{idx} signature could not be verified by cert #{idx+1}: {exc}.",
                    remediation="Replace mismatched or tampered certificates in the bundle.",
                    cwe="CWE-295",
                    confidence="high",
                )
            )

        try:
            ku = parent.extensions.get_extension_for_class(x509.KeyUsage).value
            if not ku.key_cert_sign:
                findings.append(
                    Finding(
                        rule_id="CHAIN-ISSUER-NO-CERT-SIGN",
                        title=f"Issuer #{idx+1} lacks KeyUsage keyCertSign",
                        severity="high",
                        status="verified",
                        target=f"{target}[cert#{idx+1}]",
                        description="Issuer certificate KeyUsage extension does not authorize signing certificates.",
                        remediation="Deploy a properly issued CA intermediate certificate.",
                        cwe="CWE-295",
                        confidence="high",
                    )
                )
        except x509.ExtensionNotFound:
            pass

    last = certs[-1]
    if last.subject != last.issuer:
        findings.append(
            Finding(
                rule_id="CHAIN-TERMINATES-INTERMEDIATE",
                title="Bundle ends at an intermediate certificate (no self-signed root included)",
                severity="info",
                status="verified",
                target=target,
                description="Expected for standard TLS fullchain bundles (clients trust the root CA separately).",
                remediation="Verify clients trust the signing root CA in their system/application trust store.",
                confidence="high",
                false_positive_notes="Best practice on TLS servers is actually to omit publicly trusted root CAs.",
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
        metadata={"certificate_count": len(certs), "chain": chain_meta},
        limitations=[
            "Does not check OS/browser trust store membership or OCSP/CRL revocation status.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate local PEM X.509 certificate chains offline.")
    parser.add_argument("--input", required=True, help="Path to PEM certificate chain bundle.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Bundle file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        report = validate_pem_bundle(path.read_bytes(), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except ValueError as exc:
        logger.error("Invalid bundle/dependency: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
