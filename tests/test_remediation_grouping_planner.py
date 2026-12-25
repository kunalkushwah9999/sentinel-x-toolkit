from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/10_intel_cwe_risk/remediation_grouping_planner.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_clusters_findings_by_workstream_and_sorts_by_severity(tmp_path: Path) -> None:
    p = tmp_path / "r.json"
    p.write_text(json.dumps({"findings": [{"rule_id": "HDR-DRIFT-MISSING", "severity": "low", "target": "a"}, {"rule_id": "OSV-KEV-MATCH", "severity": "critical", "target": "b"}]}), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json")
    assert res.returncode == 0
    plan = json.loads(res.stdout)["metadata"]["remediation_plan"]
    assert plan[0]["workstream"] == "dependency_supply_chain"
    assert plan[1]["workstream"] == "edge_proxy_headers"
