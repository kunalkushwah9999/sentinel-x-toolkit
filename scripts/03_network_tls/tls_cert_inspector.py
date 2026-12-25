#!/usr/bin/env python3
"""Inspect X.509 certificates offline (PEM/DER) or via authorized scoped TLS handshake.

Usage example:
    python3 scripts/03_network_tls/tls_cert_inspector.py --cert server.pem --hostname app.example.test --format json
    python3 scripts/03_network_tls/tls_cert_inspector.py \
        --host app.example.test --port 443 --scope examples/scope.example.json --confirm-authorized

Limitations & false-positive notes:
- Full certificate chain verification requires a complete trust store; self-signed
  findings are expected on local development/lab certificates.
- Offline mode uses the optional `cryptography` package when installed for rich
  key/signature parsing and falls back gracefully to Python's stdlib metadata.
"""

from __future__ import annotations

import argparse
import socket
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_RUNTIME_ERROR,
    EXIT_SCOPE_VIOLATION,
    Finding,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)
from sentinelx_core.scope import ScopeConfig, ScopeConfigError, ScopeViolation

TOOL_NAME = "tls_cert_inspector"
TOOL_VERSION = "0.1.0"

WEAK_SIG_ALGS = ("md5", "sha1")


def _host_matches_san(hostname: str, san: str) -> bool:
    h = hostname.lower().rstrip(".")
    p = san.lower().rstrip(".")
    if p.startswith("*."):
        suffix = p[2:]
        return h.endswith("." + suffix) and h.count(".") == p.count(".")
    return h == p


def parse_cert_bytes(raw: bytes) -> dict[str, Any]:
    """Parse PEM or DER certificate into normalized metadata dict."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa
    except ImportError:
        return {"parser": "unavailable", "raw_length": len(raw)}

    if b"-----BEGIN CERTIFICATE-----" in raw:
        cert = x509.load_pem_x509_certificate(raw)
    else:
        cert = x509.load_der_x509_certificate(raw)

    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = [str(x) for x in san_ext.value.get_values_for_type(x509.DNSName)]
        san_ips = [str(x) for x in san_ext.value.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        sans = []
        san_ips = []

    pub = cert.public_key()
    key_type = type(pub).__name__
    key_size: int | None = None
    if isinstance(pub, (rsa.RSAPublicKey, dsa.DSAPublicKey)):
        key_size = pub.key_size
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        key_size = pub.key_size

    sig_hash = cert.signature_hash_algorithm.name.lower() if cert.signature_hash_algorithm else "unknown"
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc

    return {
        "parser": "cryptography",
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "self_signed": cert.subject == cert.issuer,
        "serial_number": hex(cert.serial_number),
        "not_before_utc": not_before.isoformat(),
        "not_after_utc": not_after.isoformat(),
        "dns_sans": sans,
        "ip_sans": san_ips,
        "key_type": key_type,
        "key_size": key_size,
        "signature_hash": sig_hash,
    }


def evaluate_cert_metadata(
    meta: dict[str, Any],
    *,
    target: str,
    hostname: str | None = None,
    warn_days: int = 30,
    now_utc: datetime | None = None,
    mode: str = "passive-offline",
) -> ToolReport:
    started = utc_now_iso()
    now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    findings: list[Finding] = []

    if meta.get("parser") == "unavailable":
        return ToolReport(
            tool=TOOL_NAME,
            version=TOOL_VERSION,
            mode=mode,
            target=target,
            started_at=started,
            finished_at=utc_now_iso(),
            errors=["Optional package 'cryptography' is required to parse offline certificate files."],
        )

    not_before = datetime.fromisoformat(meta["not_before_utc"])
    not_after = datetime.fromisoformat(meta["not_after_utc"])
    days_left = (not_after - now).days
    meta["days_until_expiry"] = days_left

    if now < not_before:
        findings.append(
            Finding(
                rule_id="TLS-CERT-NOT-YET-VALID",
                title="Certificate validity period has not started",
                severity="high",
                status="verified",
                target=target,
                description=f"Certificate notBefore is {not_before.isoformat()} (current UTC: {now.isoformat()}).",
                remediation="Check system clock skew or deploy a currently valid certificate.",
                cwe="CWE-295",
                confidence="high",
            )
        )
    elif now > not_after:
        findings.append(
            Finding(
                rule_id="TLS-CERT-EXPIRED",
                title="TLS certificate has expired",
                severity="high",
                status="verified",
                target=target,
                description=f"Certificate expired on {not_after.isoformat()} ({abs(days_left)} day(s) ago).",
                remediation="Renew and deploy a valid certificate immediately.",
                cwe="CWE-298",
                confidence="high",
            )
        )
    elif days_left <= warn_days:
        findings.append(
            Finding(
                rule_id="TLS-CERT-EXPIRING-SOON",
                title=f"TLS certificate expires within {warn_days} days",
                severity="medium",
                status="verified",
                target=target,
                description=f"Certificate expires on {not_after.isoformat()} ({days_left} day(s) remaining).",
                remediation="Schedule automated renewal (e.g., ACME) before expiration.",
                cwe="CWE-298",
                confidence="high",
            )
        )

    if meta.get("self_signed"):
        findings.append(
            Finding(
                rule_id="TLS-CERT-SELF-SIGNED",
                title="Self-signed certificate detected (subject equals issuer)",
                severity="medium",
                status="potential",
                target=target,
                description="Self-signed certificates are untrusted by default browsers and clients.",
                remediation="Use a certificate issued by a trusted public or managed internal CA.",
                cwe="CWE-295",
                confidence="high",
                false_positive_notes="Expected for local labs, root CAs, or pinned internal services.",
            )
        )

    sig_hash = str(meta.get("signature_hash", "")).lower()
    if any(alg in sig_hash for alg in WEAK_SIG_ALGS):
        findings.append(
            Finding(
                rule_id="TLS-CERT-WEAK-SIG",
                title=f"Weak certificate signature algorithm ({sig_hash})",
                severity="high",
                status="verified",
                target=target,
                description=f"Certificate uses deprecated hash algorithm {sig_hash!r}.",
                remediation="Reissue certificate using SHA-256 or stronger.",
                cwe="CWE-327",
                confidence="high",
            )
        )

    key_type = str(meta.get("key_type", "")).lower()
    key_size = meta.get("key_size")
    if key_size is not None:
        if ("rsa" in key_type or "dsa" in key_type) and key_size < 2048:
            findings.append(
                Finding(
                    rule_id="TLS-CERT-WEAK-KEY",
                    title=f"Weak {key_type} key size ({key_size} bits)",
                    severity="high",
                    status="verified",
                    target=target,
                    description="RSA/DSA keys smaller than 2048 bits do not meet current security baselines.",
                    remediation="Generate a 2048-bit+ RSA or P-256/P-384 ECDSA key.",
                    cwe="CWE-326",
                    confidence="high",
                )
            )
        elif "ec" in key_type and key_size < 256:
            findings.append(
                Finding(
                    rule_id="TLS-CERT-WEAK-KEY",
                    title=f"Weak elliptic-curve key size ({key_size} bits)",
                    severity="high",
                    status="verified",
                    target=target,
                    description="EC keys smaller than 256 bits are below recommended baselines.",
                    remediation="Use P-256 (secp256r1) or stronger.",
                    cwe="CWE-326",
                    confidence="high",
                )
            )

    sans = meta.get("dns_sans", [])
    san_ips = meta.get("ip_sans", [])
    if not sans and not san_ips:
        findings.append(
            Finding(
                rule_id="TLS-CERT-NO-SAN",
                title="Certificate lacks Subject Alternative Name (SAN) extension",
                severity="medium",
                status="verified",
                target=target,
                description="Modern TLS clients ignore the legacy CN field and require SAN entries.",
                remediation="Reissue certificate with explicit DNS/IP SAN entries.",
                cwe="CWE-297",
                confidence="high",
            )
        )
    elif hostname:
        all_sans = [*sans, *san_ips]
        if not any(_host_matches_san(hostname, entry) for entry in all_sans):
            findings.append(
                Finding(
                    rule_id="TLS-CERT-HOSTNAME-MISMATCH",
                    title="Certificate SAN does not match requested hostname",
                    severity="high",
                    status="verified",
                    target=target,
                    description=f"Hostname {hostname!r} did not match SAN entries {all_sans}.",
                    remediation="Deploy a certificate covering the exact target hostname.",
                    cwe="CWE-297",
                    confidence="high",
                )
            )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode=mode,
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata=meta,
        limitations=[
            "Does not perform live OCSP/CRL revocation checks.",
            "Does not enumerate supported cipher suites or TLS protocol versions (see dedicated cipher/protocol scripts).",
        ],
    )


def fetch_peer_cert_der(host: str, port: int, timeout: float) -> tuple[bytes, dict[str, Any]]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
            der = tls_sock.getpeercert(binary_form=True)
            extra = {"negotiated_protocol": tls_sock.version(), "negotiated_cipher": tls_sock.cipher()}
            if not der:
                raise OSError("Server did not present a peer certificate.")
            return der, extra


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Inspect X.509 certificates offline or over scoped TLS.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--cert", help="Path to PEM or DER certificate file.")
    group.add_argument("--host", help="Authorized in-scope host to inspect via TLS handshake.")
    parser.add_argument("--port", type=int, default=443, help="TLS port for --host mode (default: 443).")
    parser.add_argument("--hostname", help="Expected hostname to verify against certificate SANs.")
    parser.add_argument("--warn-days", type=int, default=30, help="Expiry warning threshold in days.")
    add_common_args(parser, network=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    try:
        if args.cert:
            path = Path(args.cert)
            if not path.is_file():
                logger.error("Certificate file not found: %s", path)
                return EXIT_INPUT_ERROR
            meta = parse_cert_bytes(path.read_bytes())
            report = evaluate_cert_metadata(
                meta,
                target=str(path),
                hostname=args.hostname,
                warn_days=args.warn_days,
                mode="passive-offline",
            )
        else:
            if not args.scope:
                logger.error("--scope is required when using --host.")
                return EXIT_SCOPE_VIOLATION
            scope = ScopeConfig.from_file(args.scope)
            scope.check_endpoint(
                args.host,
                args.port,
                protocol="tls",
                category="tls_inspect",
                require_authorized=True,
                authorized=args.confirm_authorized,
            )
            der, extra = fetch_peer_cert_der(args.host, args.port, timeout=args.timeout)
            meta = parse_cert_bytes(der)
            meta.update(extra)
            report = evaluate_cert_metadata(
                meta,
                target=f"{args.host}:{args.port}",
                hostname=args.hostname or args.host,
                warn_days=args.warn_days,
                mode="active-scoped",
            )
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except ScopeViolation as exc:
        logger.error("Scope violation: %s", exc)
        return EXIT_SCOPE_VIOLATION
    except (ScopeConfigError, ValueError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O or TLS error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
