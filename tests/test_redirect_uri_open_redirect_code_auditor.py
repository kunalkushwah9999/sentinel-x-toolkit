from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "redirect_uri_open_redirect_code_auditor.py"


def test_flags_unvalidated_redirects_and_ignores_guarded(tmp_path: Path) -> None:
    bad = tmp_path / "redir.py"
    bad.write_text("return redirect(request.args.get('next'))\n", encoding="utf-8")
    good = tmp_path / "redir_ok.py"
    good.write_text("if url_has_allowed_host_and_scheme(n, ALLOWED_HOSTS):\n    return redirect(request.args.get('next'))\n", encoding="utf-8")
    js_bad = tmp_path / "redir.js"
    js_bad.write_text("res.redirect(req.query.returnTo);\n", encoding="utf-8")

    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    targets = [f["target"] for f in json.loads(proc.stdout)["findings"]]
    assert any("redir.py" in t for t in targets)
    assert any("redir.js" in t for t in targets)
    assert not any("redir_ok.py" in t for t in targets)
