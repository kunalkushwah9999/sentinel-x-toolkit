from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "password_reset_flow_auditor.py"


def test_flags_vulnerable_password_reset_flow(tmp_path: Path) -> None:
    src = tmp_path / "reset.py"
    src.write_text(
        "\n".join(
            [
                "def forgot_password(request, user):",
                "    reset_token = str(random.randint(1000, 9999))",
                "    link = f'https://{request.host}/reset?t={reset_token}'",
                "    if reset_token == user.stored_token:",
                "        return jsonify({'reset_link': link})",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(src), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "RESET-PREDICTABLE-TOKEN",
        "RESET-HOST-HEADER-URL",
        "RESET-TOKEN-IN-RESPONSE",
        "RESET-NON-CONSTANT-COMPARE",
        "RESET-NO-EXPIRY-CHECK",
        "RESET-NO-INVALIDATION",
    }.issubset(ids)


def test_clean_reset_flow_passes(tmp_path: Path) -> None:
    src = tmp_path / "reset_safe.py"
    src.write_text(
        "\n".join(
            [
                "def password_reset(user, supplied_token):",
                "    token = secrets.token_urlsafe(32)",
                "    expires_at = now() + timedelta(minutes=30)",
                "    if hmac.compare_digest(hash_tok(supplied_token), user.reset_hash) and not is_expired(user):",
                "        user.invalidate_reset_token()",
                "        return {'ok': True}",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(src), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 0
    assert json.loads(proc.stdout)["findings"] == []
