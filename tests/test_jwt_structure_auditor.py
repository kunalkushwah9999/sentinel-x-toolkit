"""Tests for scripts/05_auth_session/jwt_structure_auditor.py."""

from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("jwt_structure_auditor", ROOT / "scripts/05_auth_session/jwt_structure_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def _b64(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode("utf-8")).rstrip(b"=").decode("ascii")


def test_jwt_detects_alg_none_jku_and_sensitive_claim_redacted(tmp_path: Path) -> None:
    secret_claim = "DoNotLeakThisPII"
    token = f"{_b64({'alg': 'none', 'jku': 'https://evil.invalid/jwks.json', 'kid': '../secret'})}.{_b64({'sub': 'u1', 'password': secret_claim})}."
    out = tmp_path / "jwt.json"
    rc = MOD.main(["--token", token, "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    raw = out.read_text(encoding="utf-8")
    assert secret_claim not in raw
    rules = {f["rule_id"] for f in json.loads(raw)["findings"]}
    assert "JWT-ALG-NONE" in rules
    assert "JWT-EMPTY-SIGNATURE" in rules
    assert "JWT-HEADER-JKU" in rules
    assert "JWT-SUSPICIOUS-KID" in rules
    assert "JWT-MISSING-EXP" in rules
    assert "JWT-SENSITIVE-CLAIMS" in rules


def test_jwt_invalid_segments() -> None:
    assert MOD.main(["--token", "not-a-jwt"]) == 2
