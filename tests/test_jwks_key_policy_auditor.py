"""Tests for scripts/05_auth_session/jwks_key_policy_auditor.py."""

from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("jwks_key_policy_auditor", ROOT / "scripts/05_auth_session/jwks_key_policy_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_jwks_flags_symmetric_private_and_small_rsa(tmp_path: Path) -> None:
    small_n = base64.urlsafe_b64encode((1 << 1023).to_bytes(128, "big")).rstrip(b"=").decode("ascii")
    sym_val = "SecretOctKeyValueDoNotLeak"
    jwks = tmp_path / "jwks.json"
    jwks.write_text(
        json.dumps(
            {
                "keys": [
                    {"kty": "oct", "k": sym_val, "kid": "k1"},
                    {"kty": "RSA", "n": small_n, "e": "AQAB", "d": "priv", "kid": "k1", "alg": "none"},
                ]
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    rc = MOD.main(["--input", str(jwks), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    raw = out.read_text(encoding="utf-8")
    assert sym_val not in raw
    rules = {f["rule_id"] for f in json.loads(raw)["findings"]}
    assert "JWKS-SYMMETRIC-KEY-EXPOSED" in rules
    assert "JWKS-PRIVATE-KEY-MATERIAL" in rules
    assert "JWKS-WEAK-RSA-KEY" in rules
    assert "JWKS-DUPLICATE-KID" in rules
    assert "JWKS-ALG-NONE" in rules
