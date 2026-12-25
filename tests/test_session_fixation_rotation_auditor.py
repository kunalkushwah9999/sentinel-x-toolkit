from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "session_fixation_rotation_auditor.py"


def test_python_express_php_missing_rotation(tmp_path: Path) -> None:
    py_bad = tmp_path / "auth.py"
    py_bad.write_text("def login(session, uid):\n    session['user_id'] = uid\n", encoding="utf-8")
    py_good = tmp_path / "auth_ok.py"
    py_good.write_text("def login(request, session, uid):\n    request.session.cycle_key()\n    session['user_id'] = uid\n", encoding="utf-8")
    js_bad = tmp_path / "login.js"
    js_bad.write_text("app.post('/login', (req, res) => { req.session.userId = 42; res.end(); });\n", encoding="utf-8")
    js_good = tmp_path / "login_ok.js"
    js_good.write_text("app.post('/login', (req, res) => { req.session.regenerate(() => { req.session.userId = 42; }); });\n", encoding="utf-8")
    php_bad = tmp_path / "login.php"
    php_bad.write_text("<?php $_SESSION['user_id'] = 7; ?>\n", encoding="utf-8")

    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    findings = json.loads(proc.stdout)["findings"]
    ids = {f["rule_id"] for f in findings}
    targets = " ".join(f["target"] for f in findings)
    assert ids == {"SESS-FIXATION-NO-ROTATE", "SESS-FIXATION-EXPRESS-NO-REGEN", "SESS-FIXATION-PHP-NO-REGEN"}
    assert "auth_ok.py" not in targets
    assert "login_ok.js" not in targets
