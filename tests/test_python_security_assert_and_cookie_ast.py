from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "python_security_assert_and_cookie_ast.py"


def test_detects_assert_except_pass_mark_safe_and_bind(tmp_path: Path) -> None:
    app = tmp_path / "views.py"
    app.write_text(
        "\n".join(
            [
                "def admin_view(user, raw_html, app):",
                "    assert user.is_admin",
                "    try:",
                "        check()",
                "    except Exception:",
                "        pass",
                "    a = mark_safe(raw_html)",
                "    b = mark_safe('<b>static</b>')",
                "    app.run(host='0.0.0.0')",
                "    return a, b",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--input", str(app), "--format", "json", "--fail-on-findings"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    findings = json.loads(proc.stdout)["findings"]
    ids = [f["rule_id"] for f in findings]
    assert "PYWEB-SECURITY-ASSERT" in ids
    assert "PYWEB-SILENT-EXCEPT-PASS" in ids
    assert ids.count("PYWEB-MARK-SAFE-DYNAMIC") == 1  # literal '<b>static</b>' ignored
    assert "PYWEB-BIND-ALL-INTERFACES" in ids


def test_test_file_suppresses_assert_and_except(tmp_path: Path) -> None:
    tfile = tmp_path / "test_auth.py"
    tfile.write_text("def test_x(user):\n    assert user.is_admin\n    try:\n        pass\n    except Exception:\n        pass\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tfile), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 0
    assert json.loads(proc.stdout)["findings"] == []


def test_missing_input_exits_2(tmp_path: Path) -> None:
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path / "nope.py")], capture_output=True, text=True)
    assert proc.returncode == 2
