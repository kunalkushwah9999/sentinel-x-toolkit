from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "js_beautify_and_sink_context_analyzer.py"


def test_beautifies_minified_js_and_redacts_long_literals(tmp_path: Path) -> None:
    tok = "SUPER_LONG_SECRET_TOKEN_XYZ_123456"
    f = tmp_path / "app.min.js"
    f.write_text(f"function f(){{const t='{tok}';el.innerHTML=x;postMessage(t,'*');}}", encoding="utf-8")
    out_js = tmp_path / "pretty.js"
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(f), "--write-formatted", str(out_js), "--format", "json"], capture_output=True, text=True)
    assert proc.returncode == 0
    assert tok not in proc.stdout
    meta = json.loads(proc.stdout)["metadata"]
    assert meta["keyword_counts"]["innerHTML"] == 1
    assert meta["keyword_counts"]["postMessage"] == 1
    assert out_js.is_file() and out_js.read_text(encoding="utf-8").count("\n") >= 3
