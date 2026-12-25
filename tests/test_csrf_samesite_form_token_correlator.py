from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "csrf_samesite_form_token_correlator.py"


def test_escalates_missing_csrf_with_samesite_none(tmp_path: Path) -> None:
    html = tmp_path / "transfer.html"
    html.write_text('<form method="POST" action="/send"><input name="amt"></form>\n', encoding="utf-8")
    cookies = tmp_path / "cookies.txt"
    cookies.write_text("Set-Cookie: sid=SECRET_DO_NOT_LEAK; Secure; SameSite=None\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(html), "--cookies", str(cookies), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    assert "SECRET_DO_NOT_LEAK" not in proc.stdout
    findings = json.loads(proc.stdout)["findings"]
    assert findings[0]["rule_id"] == "CSRF-FORM-NO-TOKEN"
    assert findings[0]["severity"] == "high"
