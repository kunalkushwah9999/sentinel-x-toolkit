from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "mfa_totp_otp_code_auditor.py"


def test_detects_weak_otp_flaws_and_passes_clean(tmp_path: Path) -> None:
    bad = tmp_path / "otp.py"
    bad.write_text(
        "\n".join(
            [
                "def send_otp(user, supplied):",
                "    otp_code = random.randint(100000, 999999)",
                "    if otp_code == supplied: pass",
                "    return jsonify({'otp_code': otp_code})",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(bad), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "MFA-WEAK-OTP-PRNG",
        "MFA-OTP-RETURNED-IN-RESPONSE",
        "MFA-OTP-NON-CONST-COMPARE",
        "MFA-NO-ATTEMPT-LOCKOUT",
        "MFA-NO-EXPIRY-CHECK",
    }.issubset(ids)
