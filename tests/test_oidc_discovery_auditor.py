"""Tests for scripts/05_auth_session/oidc_discovery_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("oidc_discovery_auditor", ROOT / "scripts/05_auth_session/oidc_discovery_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_oidc_discovery_flags_risks(tmp_path: Path) -> None:
    cfg = tmp_path / "oidc.json"
    cfg.write_text(
        json.dumps(
            {
                "issuer": "http://auth.example.test",
                "authorization_endpoint": "https://auth.example.test/auth",
                "token_endpoint": "https://auth.example.test/token",
                "jwks_uri": "https://auth.example.test/jwks",
                "code_challenge_methods_supported": ["plain", "S256"],
                "response_types_supported": ["code", "id_token token"],
                "grant_types_supported": ["authorization_code", "password"],
                "id_token_signing_alg_values_supported": ["RS256", "none", "HS256"],
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "oidc_out.json"
    rc = MOD.main(["--input", str(cfg), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "OIDC-HTTP-ENDPOINT" in rules
    assert "OIDC-PKCE-PLAIN-SUPPORTED" in rules
    assert "OIDC-IMPLICIT-RESPONSE-TYPE" in rules
    assert "OIDC-DEPRECATED-GRANT" in rules
    assert "OIDC-ALG-NONE-SUPPORTED" in rules
    assert "OIDC-SYMMETRIC-SIGNING-ALG" in rules
    assert "OIDC-NO-REVOCATION-ENDPOINT" in rules


def test_oidc_url_mode_requires_scope() -> None:
    assert MOD.main(["--url", "https://auth.example.test/.well-known/openid-configuration"]) == 3
