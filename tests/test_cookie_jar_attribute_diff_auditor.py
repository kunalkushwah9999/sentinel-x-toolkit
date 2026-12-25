from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "cookie_jar_attribute_diff_auditor.py"


def test_detects_cookie_attribute_regressions_and_redacts_values(tmp_path: Path) -> None:
    secret_a = "SESSION_SECRET_VAL_AAA"
    secret_b = "SESSION_SECRET_VAL_BBB"
    base = tmp_path / "before.txt"
    curr = tmp_path / "after.txt"
    base.write_text(f"Set-Cookie: sid={secret_a}; Secure; HttpOnly; SameSite=Strict\n", encoding="utf-8")
    curr.write_text(f"Set-Cookie: sid={secret_b}; SameSite=None; Domain=.example.test\n", encoding="utf-8")

    proc = subprocess.run([sys.executable, str(SCRIPT), "--baseline", str(base), "--current", str(curr), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    assert secret_a not in proc.stdout and secret_b not in proc.stdout
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "COOKIE-DIFF-DROPPED-SECURE",
        "COOKIE-DIFF-DROPPED-HTTPONLY",
        "COOKIE-DIFF-SAMESITE-WEAKENED",
        "COOKIE-DIFF-DOMAIN-WIDENED",
    }.issubset(ids)
