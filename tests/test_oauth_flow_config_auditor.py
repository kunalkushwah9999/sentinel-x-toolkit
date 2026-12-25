"""Tests for scripts/05_auth_session/oauth_flow_config_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("oauth_flow_config_auditor", ROOT / "scripts/05_auth_session/oauth_flow_config_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_oauth_flags_risks_and_redacts_secret(tmp_path: Path) -> None:
    secret_val = "SuperSecretOAuthClientVal99"
    cfg = tmp_path / "oauth.json"
    cfg.write_text(
        json.dumps(
            {
                "client_type": "spa",
                "issuer": "http://auth.example.test",
                "grant_types": ["implicit", "password", "authorization_code", "refresh_token"],
                "response_types": ["token", "code"],
                "code_challenge_methods_supported": ["plain"],
                "use_state": False,
                "redirect_uris": ["https://*.example.test/cb", "http://app.example.test/cb#frag", "http://127.0.0.1:8080/cb"],
                "client_secret": secret_val,
                "scopes": ["openid", "admin"],
                "refresh_token_rotation": False,
                "access_token_ttl_seconds": 86400,
                "refresh_token_ttl_seconds": 9999999,
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    rc = MOD.main(["--input", str(cfg), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    raw = out.read_text(encoding="utf-8")
    assert secret_val not in raw
    rules = {f["rule_id"] for f in json.loads(raw)["findings"]}
    for expected in (
        "OAUTH-IMPLICIT-FLOW",
        "OAUTH-ROPC-GRANT",
        "OAUTH-PKCE-WEAK-OR-DISABLED",
        "OAUTH-STATE-DISABLED",
        "OAUTH-WILDCARD-REDIRECT",
        "OAUTH-FRAGMENT-REDIRECT",
        "OAUTH-INSECURE-HTTP-REDIRECT",
        "OAUTH-HARDCODED-CLIENT-SECRET",
        "OAUTH-BROAD-SCOPES",
        "OAUTH-NO-REFRESH-ROTATION",
        "OAUTH-LONG-ACCESS-TOKEN-TTL",
        "OAUTH-LONG-REFRESH-TOKEN-TTL",
        "OAUTH-HTTP-ISSUER",
    ):
        assert expected in rules


def test_oauth_hardened_config_passes(tmp_path: Path) -> None:
    cfg = tmp_path / "ok.json"
    cfg.write_text(
        json.dumps(
            {
                "client_type": "public",
                "issuer": "https://auth.example.test",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "code_challenge_methods_supported": ["S256"],
                "require_state": True,
                "redirect_uris": ["https://app.example.test/callback", "http://127.0.0.1:9000/cb"],
                "scopes": ["openid", "profile"],
                "refresh_token_rotation": True,
                "access_token_ttl_seconds": 900,
                "refresh_token_ttl_seconds": 86400 * 7,
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "ok_out.json"
    assert MOD.main(["--input", str(cfg), "--format", "json", "--output", str(out), "--fail-on-findings"]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["findings"] == []
