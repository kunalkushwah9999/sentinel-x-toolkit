"""Tests for scripts/09_validation_evidence/evidence_redactor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("evidence_redactor", ROOT / "scripts/09_validation_evidence/evidence_redactor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_evidence_redactor_har_luhn_and_attr_preservation(tmp_path: Path) -> None:
    fake_tok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.abc123def456"
    fake_aws = "AKIA" + "1234ABCD5678EFGH"
    luhn_test_num = "4111111111111111"  # standard synthetic Luhn-valid test number
    non_luhn_id = "4111111111111112"

    inp = tmp_path / "evidence.har"
    inp.write_text(
        json.dumps(
            {
                "log": {
                    "url": "https://app.example.test/cb?access_token=SecretQueryTok&page=1",
                    "headers": [
                        {"name": "Authorization", "value": f"Bearer {fake_tok}"},
                        {"name": "Set-Cookie", "value": "sid=RawSessVal; Secure; HttpOnly; SameSite=Strict"},
                    ],
                    "note": f"user@example.test aws={fake_aws} card={luhn_test_num} id={non_luhn_id}",
                }
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "clean.har"
    stats_out = tmp_path / "stats.json"
    assert MOD.main(["--input", str(inp), "--output", str(out), "--stats-json", str(stats_out)]) == 0
    raw = out.read_text(encoding="utf-8")
    assert fake_tok not in raw
    assert fake_aws not in raw
    assert "SecretQueryTok" not in raw
    assert "RawSessVal" not in raw
    assert "user@example.test" not in raw
    assert luhn_test_num not in raw
    assert non_luhn_id in raw  # non-Luhn numeric ID must stay intact
    assert "Secure; HttpOnly; SameSite=Strict" in raw  # attributes preserved
    assert json.loads(stats_out.read_text(encoding="utf-8"))["total_redactions"] >= 6
