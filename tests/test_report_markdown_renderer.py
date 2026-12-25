from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/09_validation_evidence/report_markdown_renderer.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_renders_sorted_escaped_markdown_report(tmp_path: Path) -> None:
    rep = {
        "tool": "demo_scanner",
        "version": "1.0.0",
        "mode": "offline-static",
        "target": "app.example.test",
        "findings": [
            {"rule_id": "LOW-1", "severity": "low", "status": "potential", "target": "x", "title": "Low | pipe", "cwe": "CWE-200", "description": "d", "remediation": "r"},
            {"rule_id": "HIGH-1", "severity": "high", "status": "verified", "target": "y", "title": "High issue", "cwe": "CWE-693", "description": "d2", "remediation": "r2", "false_positive_notes": "none"},
        ],
        "limitations": ["Offline only."],
    }
    inp = tmp_path / "rep.json"
    out = tmp_path / "rep.md"
    inp.write_text(json.dumps(rep), encoding="utf-8")
    res = _run("--input", str(inp), "--output", str(out))
    assert res.returncode == 0
    md = out.read_text(encoding="utf-8")
    assert md.index("HIGH-1") < md.index("LOW-1")
    assert r"Low \| pipe" in md
    assert "## Limitations" in md
