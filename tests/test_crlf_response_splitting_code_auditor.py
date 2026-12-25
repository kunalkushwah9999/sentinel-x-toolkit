from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "crlf_response_splitting_code_auditor.py"


def test_detects_crlf_header_sinks_and_ignores_sanitized(tmp_path: Path) -> None:
    (tmp_path / "bad.js").write_text("res.setHeader('X-Custom', req.query.val);\n", encoding="utf-8")
    (tmp_path / "bad.py").write_text("response.headers['X-User'] = request.args.get('u')\n", encoding="utf-8")
    (tmp_path / "ok.js").write_text("res.setHeader('X-Custom', sanitize(req.query.val));\n", encoding="utf-8")

    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    targets = [f["target"] for f in json.loads(proc.stdout)["findings"]]
    assert any("bad.js" in t for t in targets)
    assert any("bad.py" in t for t in targets)
    assert not any("ok.js" in t for t in targets)
