from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "security_control_coverage_scorer.py"


def test_scores_10_domains_and_outputs_markdown(tmp_path: Path) -> None:
    bundle = {
        "metadata": {
            "review_queue": [
                {"cwe": "CWE-639", "severity": "critical"},
                {"cwe": "CWE-79", "severity": "high"},
            ]
        }
    }
    p = tmp_path / "bundle.json"
    p.write_text(json.dumps(bundle), encoding="utf-8")
    md = tmp_path / "score.md"
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--markdown-output", str(md), "--format", "json"], capture_output=True, text=True)
    assert proc.returncode == 0
    meta = json.loads(proc.stdout)["metadata"]
    assert meta["items_evaluated"] == 2
    assert meta["domains"][0]["domain"] == "Authz/BOLA"
    assert meta["domains"][0]["health_score"] == 70
    assert md.is_file()
