"""Tests for scripts/01_passive_recon/security_txt_validator.py."""

from __future__ import annotations

import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("security_txt_validator", ROOT / "scripts/01_passive_recon/security_txt_validator.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_compliant_rfc9116_passes() -> None:
    txt = "\n".join(
        [
            "Contact: mailto:security@example.test",
            "Expires: 2027-06-01T00:00:00Z",
            "Canonical: https://app.example.test/.well-known/security.txt",
            "Preferred-Languages: en, hi",
            "Policy: https://app.example.test/security-policy",
        ]
    )
    rep = MOD.validate_security_txt(txt, "security.txt", now_utc=datetime(2026, 12, 25, tzinfo=timezone.utc))
    assert rep.findings == []
    assert rep.metadata["rfc9116_compliant_structure"] is True


def test_pgp_envelope_expired_http_and_duplicate_fields() -> None:
    txt = "\n".join(
        [
            "-----BEGIN PGP SIGNED MESSAGE-----",
            "Hash: SHA256",
            "",
            "Contact: http://example.test/sec",
            "Expires: 2025-01-01T00:00:00Z",
            "Expires: 2027-01-01T00:00:00Z",
            "Policy: http://example.test/policy",
            "Preferred-Languages: en",
            "Preferred-Languages: invalid_tag!",
            "-----BEGIN PGP SIGNATURE-----",
            "fake",
            "-----END PGP SIGNATURE-----",
        ]
    )
    rep = MOD.validate_security_txt(txt, "signed.txt", now_utc=datetime(2026, 12, 25, tzinfo=timezone.utc))
    rules = {f.rule_id for f in rep.findings}
    assert rep.metadata["pgp_signed_envelope_detected"] is True
    assert "SECTXT-INSECURE-CONTACT-HTTP" in rules
    assert "SECTXT-DUPLICATE-EXPIRES" in rules
    assert "SECTXT-EXPIRED" in rules
    assert "SECTXT-NON-HTTPS-URI" in rules
    assert "SECTXT-DUPLICATE-SINGLETON" in rules
    assert "SECTXT-INVALID-LANG-TAG" in rules
    assert "SECTXT-SIGNED-NO-CANONICAL" in rules


def test_url_mode_requires_scope() -> None:
    assert MOD.main(["--url", "https://app.example.test/.well-known/security.txt"]) == 3
