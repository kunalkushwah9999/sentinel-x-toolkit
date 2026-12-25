from __future__ import annotations

import datetime as dt
import json
import subprocess
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/03_network_tls/cert_expiry_calendar.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_expired_and_expiring_real_pem_certs(tmp_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "app.example.test")])
    now = dt.datetime(2026, 12, 25, tzinfo=dt.timezone.utc)
    for fname, delta in [("expired.pem", -5), ("soon.pem", 5), ("ok.pem", 90)]:
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=30))
            .not_valid_after(now + dt.timedelta(days=delta))
            .sign(key, hashes.SHA256())
        )
        (tmp_path / fname).write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    res = _run("--input", str(tmp_path), "--as-of", "2026-12-25T00:00:00Z", "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert rules == {"CERT-EXPIRED", "CERT-EXPIRING-CRITICAL"}
