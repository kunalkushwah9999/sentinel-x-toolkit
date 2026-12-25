from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "email_verification_logic_auditor.py"


def test_flags_email_verification_flaws(tmp_path: Path) -> None:
    src = tmp_path / "signup.py"
    src.write_text(
        "\n".join(
            [
                "def verify_email_handler(user, request, new_email):",
                "    email_verified = request.json.get('email_verified')",
                "    code = random.randint(100000, 999999)",
                "    user.email = new_email",
                "    return code, email_verified",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(src), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert "EMAIL-CLIENT-CONTROLLED-VERIFIED" in ids
    assert "EMAIL-WEAK-VERIF-TOKEN" in ids
    assert "EMAIL-CHANGE-NO-REVERIFY" in ids


def test_safe_email_change_passes(tmp_path: Path) -> None:
    src = tmp_path / "change_email_safe.py"
    src.write_text(
        "\n".join(
            [
                "def change_email(user, current_password, new_email):",
                "    if not check_password(user, current_password):",
                "        raise PermissionError()",
                "    user.pending_email = new_email",
                "    user.email = new_email",
                "    user.is_verified = False",
                "    tok = secrets.token_urlsafe(32)",
                "    return tok",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(src), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 0
    assert json.loads(proc.stdout)["findings"] == []
