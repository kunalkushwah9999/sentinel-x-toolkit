from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/10_intel_cwe_risk/control_gap_matrix.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_maps_control_themes_and_flags_high_gaps(tmp_path: Path) -> None:
    p = tmp_path / "r.json"
    p.write_text(json.dumps({"findings": [{"rule_id": "R1", "cwe": "CWE-862", "severity": "high"}, {"rule_id": "R2", "cwe": "CWE-693", "severity": "low"}]}), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    data = json.loads(res.stdout)
    assert data["metadata"]["control_matrix"]["authorization"]["status"] == "gap_observed"
    assert data["metadata"]["control_matrix"]["security_headers_cors"]["status"] == "minor_notes"
    assert data["findings"][0]["target"] == "authorization"
