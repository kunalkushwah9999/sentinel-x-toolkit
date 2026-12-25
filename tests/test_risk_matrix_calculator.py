from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/10_intel_cwe_risk/risk_matrix_calculator.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_computes_asset_adjusted_scores_and_ranks_descending(tmp_path: Path) -> None:
    rep = {
        "findings": [
            {"rule_id": "LOW1", "severity": "low", "confidence": "low", "status": "potential", "target": "a"},
            {"rule_id": "HIGH1", "severity": "high", "confidence": "high", "status": "verified", "target": "b"},
        ]
    }
    p = tmp_path / "r.json"
    p.write_text(json.dumps(rep), encoding="utf-8")
    res = _run("--input", str(p), "--exposure", "internet", "--data-sensitivity", "pii", "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    ranked = json.loads(res.stdout)["metadata"]["ranked_findings"]
    assert ranked[0]["rule_id"] == "HIGH1"
    assert ranked[0]["score"] == 25
    assert ranked[0]["risk_tier"] == "critical"
