from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "finding_retest_checklist_generator.py"


def test_generates_json_and_markdown_retest_checklist(tmp_path: Path) -> None:
    inp = tmp_path / "report.json"
    inp.write_text(
        json.dumps(
            {
                "findings": [
                    {"rule_id": "R-1", "cwe": "CWE-639", "severity": "critical", "target": "api.py:10", "remediation": "Check owner"},
                    {"rule_id": "R-2", "cwe": "CWE-79", "severity": "medium", "target": "ui.tsx:4", "remediation": "Escape HTML"},
                ]
            }
        ),
        encoding="utf-8",
    )
    md_out = tmp_path / "retest.md"
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--input", str(inp), "--markdown-output", str(md_out), "--format", "json"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0
    meta = json.loads(proc.stdout)["metadata"]
    assert meta["items_count"] == 2
    assert meta["checklist"][0]["sla_days"] == 7
    assert meta["checklist"][1]["sla_days"] == 30
    md = md_out.read_text(encoding="utf-8")
    assert "CWE-639" in md and "pending_retest" not in md and "[ ] Verified" in md
