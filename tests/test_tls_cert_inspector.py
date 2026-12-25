"""Tests for scripts/03_network_tls/tls_cert_inspector.py."""

from __future__ import annotations

import datetime
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("tls_cert_inspector", ROOT / "scripts/03_network_tls/tls_cert_inspector.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def _generate_test_cert(path: Path, *, san_dns: str, days_valid: int, key_bits: int = 2048) -> None:
    crypto = pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    _ = crypto
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_bits)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, san_dns)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=5))
        .not_valid_after(now + datetime.timedelta(days=days_valid))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(san_dns)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def test_cert_hostname_mismatch_and_self_signed(tmp_path: Path) -> None:
    cert_file = tmp_path / "cert.pem"
    _generate_test_cert(cert_file, san_dns="app.example.test", days_valid=10)
    out = tmp_path / "out.json"
    rc = MOD.main(
        ["--cert", str(cert_file), "--hostname", "other.example.test", "--warn-days", "30", "--format", "json", "--output", str(out)]
    )
    assert rc == 0
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "TLS-CERT-SELF-SIGNED" in rules
    assert "TLS-CERT-EXPIRING-SOON" in rules
    assert "TLS-CERT-HOSTNAME-MISMATCH" in rules


def test_host_mode_requires_scope() -> None:
    assert MOD.main(["--host", "app.example.test", "--port", "443"]) == 3
