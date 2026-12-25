from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/05_auth_session/passkey_webauthn_config_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_webauthn_misconfigs_and_allows_strict_rp(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(
        json.dumps({
            "rpId": "*.example.test",
            "expectedOrigins": ["http://evil.other.test", "https://*"],
            "userVerification": "discouraged",
            "challenge_bytes": 8,
            "timeout_ms": 600000,
            "pubKeyCredParams": [{"alg": -257}],
        }),
        encoding="utf-8",
    )
    res = _run("--input", str(bad), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "WEBAUTHN-WILDCARD-RP-ID",
        "WEBAUTHN-HTTP-ORIGIN",
        "WEBAUTHN-WILDCARD-ORIGIN",
        "WEBAUTHN-ORIGIN-RP-MISMATCH",
        "WEBAUTHN-UV-DISCOURAGED",
        "WEBAUTHN-SHORT-CHALLENGE",
        "WEBAUTHN-LONG-TIMEOUT",
        "WEBAUTHN-NO-MODERN-ALG",
    } <= rules

    good = tmp_path / "good.json"
    good.write_text(
        json.dumps({
            "rpId": "example.test",
            "expectedOrigins": ["https://app.example.test"],
            "userVerification": "required",
            "challenge_bytes": 32,
            "timeout_ms": 60000,
            "pubKeyCredParams": [{"alg": -7}, {"alg": -8}],
        }),
        encoding="utf-8",
    )
    res_good = _run("--input", str(good), "--format", "json", "--fail-on-findings")
    assert res_good.returncode == 0
    assert json.loads(res_good.stdout)["findings"] == []
