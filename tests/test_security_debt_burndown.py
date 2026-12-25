from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/10_intel_cwe_risk/security_debt_burndown.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_tracks_improving_and_worsening_trends(tmp_path: Path) -> None:
    s1 = tmp_path / "s1.json"
    s2 = tmp_path / "s2.json"
    s1.write_text(json.dumps({"findings": [{"rule_id": "R1", "target": "a", "severity": "high"}]}), encoding="utf-8")
    s2.write_text(json.dumps({"findings": [{"rule_id": "R1", "target": "a", "severity": "high"}, {"rule_id": "R2", "target": "b", "severity": "medium"}]}), encoding="utf-8")
    res = _run("--snapshots", str(s1), str(s2), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    data = json.loads(res.stdout)
    assert data["metadata"]["trend"] == "worsening"
    assert data["metadata"]["total_delta"] == 1
    assert data["findings"][0]["rule_id"] == "DEBT-BURNDOWN-WORSENING"
