from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/05_auth_session/mfa_policy_config_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_mfa_gaps_and_redacts_usernames(tmp_path: Path) -> None:
    cfg = {
        "enforce_mfa": False,
        "allowed_methods": ["sms"],
        "remember_device_days": 90,
        "max_failed_attempts": 25,
        "users": [
            {"username": "admin_alice_secret", "roles": ["admin"], "mfa_enabled": False},
            {"username": "bob_secret", "roles": ["viewer"], "mfa_enabled": False},
        ],
    }
    p = tmp_path / "mfa.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    assert "admin_alice_secret" not in res.stdout
    assert "bob_secret" not in res.stdout
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "MFA-GLOBALLY-DISABLED",
        "MFA-SMS-ONLY",
        "MFA-REMEMBER-TOO-LONG",
        "MFA-WEAK-RATE-LIMIT",
        "MFA-PRIV-ACCOUNTS-MISSING",
        "MFA-USERS-MISSING",
    } <= rules
