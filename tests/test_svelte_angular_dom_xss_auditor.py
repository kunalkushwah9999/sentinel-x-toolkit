from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "svelte_angular_dom_xss_auditor.py"


def test_detects_svelte_and_angular_xss_sinks(tmp_path: Path) -> None:
    (tmp_path / "View.svelte").write_text("{@html content}\n", encoding="utf-8")
    (tmp_path / "cmp.ts").write_text("this.s.bypassSecurityTrustHtml(x);\n", encoding="utf-8")
    (tmp_path / "cmp.html").write_text('<div [innerHTML]="x"></div>\n', encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {"SVELTE-RAW-HTML", "ANGULAR-BYPASS-TRUST", "ANGULAR-INNERHTML-BIND"}.issubset(ids)
