"""Tests for scripts/05_auth_session/cookie_security_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("cookie_security_auditor", ROOT / "scripts/05_auth_session/cookie_security_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_cookie_audit_flags_missing_attrs_and_redacts_value(tmp_path: Path) -> None:
    secret_val = "SuperSecretSessionValue123456"
    inp = tmp_path / "cookies.txt"
    inp.write_text(
        f"Set-Cookie: __Host-session={secret_val}; Domain=.example.test; Path=/app; SameSite=None; Max-Age=9999999\n",
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    rc = MOD.main(["--input", str(inp), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    raw = out.read_text(encoding="utf-8")
    assert secret_val not in raw  # value must never be emitted
    rules = {f["rule_id"] for f in json.loads(raw)["findings"]}
    assert "COOKIE-MISSING-SECURE" in rules
    assert "COOKIE-MISSING-HTTPONLY" in rules
    assert "COOKIE-SAMESITE-NONE-INSECURE" in rules
    assert "COOKIE-HOST-PREFIX-VIOLATION" in rules
    assert "COOKIE-BROAD-DOMAIN" in rules
    assert "COOKIE-LONG-LIFETIME" in rules


def test_hardened_cookie_passes(tmp_path: Path) -> None:
    inp = tmp_path / "ok.txt"
    inp.write_text(
        "Set-Cookie: __Host-sid=a9f8c7d6e5b4a3f29182736455; Secure; HttpOnly; SameSite=Strict; Path=/\n",
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    rc = MOD.main(["--input", str(inp), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 0
    assert json.loads(out.read_text(encoding="utf-8"))["findings"] == []
