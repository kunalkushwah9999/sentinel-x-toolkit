"""Tests for scripts/05_auth_session/session_config_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("session_config_auditor", ROOT / "scripts/05_auth_session/session_config_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_session_config_redacts_secret_key_and_flags_pickle(tmp_path: Path) -> None:
    secret_val = "short-insecure-django-key"
    cfg = tmp_path / "settings.py"
    cfg.write_text(
        "\n".join(
            [
                f"SECRET_KEY = '{secret_val}'",
                "SESSION_COOKIE_SECURE = False",
                "SESSION_COOKIE_HTTPONLY = False",
                "SESSION_COOKIE_SAMESITE = 'None'",
                "SESSION_SERIALIZER = 'django.contrib.sessions.serializers.PickleSerializer'",
                "SESSION_COOKIE_AGE = 9999999",
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "sess.json"
    assert MOD.main(["--input", str(cfg), "--format", "json", "--output", str(out), "--fail-on-findings"]) == 1
    raw = out.read_text(encoding="utf-8")
    assert secret_val not in raw
    rules = {f["rule_id"] for f in json.loads(raw)["findings"]}
    assert "SESS-HARDCODED-SECRET" in rules
    assert "SESS-SECURE-FALSE" in rules
    assert "SESS-HTTPONLY-FALSE" in rules
    assert "SESS-SAMESITE-NONE" in rules
    assert "SESS-PICKLE-SERIALIZER" in rules
    assert "SESS-LONG-LIFETIME" in rules
