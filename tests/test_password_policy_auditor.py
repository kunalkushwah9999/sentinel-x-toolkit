"""Tests for scripts/05_auth_session/password_policy_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("password_policy_auditor", ROOT / "scripts/05_auth_session/password_policy_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_password_policy_nist_checks(tmp_path: Path) -> None:
    pol = tmp_path / "p.json"
    pol.write_text(
        json.dumps(
            {
                "min_length": 6,
                "max_length": 20,
                "breached_password_check": False,
                "allow_spaces": False,
                "force_periodic_rotation_days": 90,
                "security_questions_enabled": True,
                "rate_limit_enabled": False,
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    assert MOD.main(["--input", str(pol), "--format", "json", "--output", str(out), "--fail-on-findings"]) == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "PWD-MIN-LENGTH-LOW" in rules
    assert "PWD-MAX-LENGTH-LOW" in rules
    assert "PWD-NO-BREACH-CHECK" in rules
    assert "PWD-BLOCKS-PASSPHRASES" in rules
    assert "PWD-PERIODIC-ROTATION" in rules
    assert "PWD-KBA-ENABLED" in rules
    assert "PWD-NO-LOGIN-RATE-LIMIT" in rules
