from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "http_trace_method_and_verb_tamper_auditor.py"


def test_detects_trace_mixed_get_mutating_and_app_all(tmp_path: Path) -> None:
    (tmp_path / "apache.conf").write_text("TraceEnable On\n", encoding="utf-8")
    (tmp_path / "routes.py").write_text("@app.route('/account/delete', methods=['GET', 'POST'])\ndef d(): pass\n", encoding="utf-8")
    (tmp_path / "srv.js").write_text("app.all('/api/admin', handler);\n", encoding="utf-8")

    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "HTTP-TRACE-ENABLED",
        "HTTP-MIXED-GET-MUTATING-ROUTE",
        "HTTP-EXPRESS-APP-ALL-REVIEW",
    }.issubset(ids)
