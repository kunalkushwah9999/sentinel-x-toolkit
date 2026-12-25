from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/05_auth_session/token_ttl_policy_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_normalizes_units_and_flags_excessive_and_never_expiring_ttls(tmp_path: Path) -> None:
    cfg = tmp_path / "auth.json"
    cfg.write_text(
        json.dumps({
            "access_token_ttl": "24h",
            "refresh_token_ttl": "90d",
            "password_reset_expiry_min": 180,
            "otp_ttl": 900,
            "session_max_age_ms": 604800000,
            "id_token_expiration": None,
        }),
        encoding="utf-8",
    )
    res = _run("--input", str(cfg), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "TTL-ACCESS_TOKEN-TOO-LONG",
        "TTL-REFRESH_TOKEN-TOO-LONG",
        "TTL-PASSWORD_RESET-TOO-LONG",
        "TTL-OTP_CODE-TOO-LONG",
        "TTL-SESSION-TOO-LONG",
        "TTL-NEVER-EXPIRES",
    } <= rules


def test_good_ttls_pass(tmp_path: Path) -> None:
    env = tmp_path / "good.env"
    env.write_text("ACCESS_TOKEN_TTL=15m\nREFRESH_TOKEN_TTL=7d\nOTP_TTL=300\n", encoding="utf-8")
    res = _run("--input", str(env), "--format", "json", "--fail-on-findings")
    assert res.returncode == 0
    assert json.loads(res.stdout)["findings"] == []
