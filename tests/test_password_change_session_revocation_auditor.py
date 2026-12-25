from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "password_change_session_revocation_auditor.py"


def test_flags_missing_stepup_and_revocation_and_passes_safe(tmp_path: Path) -> None:
    bad = tmp_path / "pw_bad.py"
    bad.write_text("def change_password(user, new_pw):\n    user.set_password(new_pw)\n", encoding="utf-8")
    good = tmp_path / "pw_ok.py"
    good.write_text("def change_password(user, current_password, new_pw):\n    check_password(user, current_password)\n    user.revoke_all_sessions()\n", encoding="utf-8")

    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    findings = json.loads(proc.stdout)["findings"]
    ids = {f["rule_id"] for f in findings}
    targets = " ".join(f["target"] for f in findings)
    assert ids == {"CRED-CHANGE-NO-STEPUP", "CRED-CHANGE-NO-SESSION-REVOKE"}
    assert "pw_ok.py" not in targets
