from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/09_validation_evidence/finding_confidence_scorer.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_downgrades_overstated_unverified_confidence(tmp_path: Path) -> None:
    rep = {
        "findings": [
            {"rule_id": "R1", "status": "potential", "confidence": "high", "target": "a", "description": "short", "evidence": {}},
            {"rule_id": "R2", "status": "verified", "confidence": "high", "target": "b", "cwe": "CWE-693", "description": "Clear verified finding with details.", "evidence": {"header": "h", "val": "x"}},
        ]
    }
    p = tmp_path / "r.json"
    p.write_text(json.dumps(rep), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    data = json.loads(res.stdout)
    assert data["metadata"]["downgraded_count"] == 1
    scores = {s["rule_id"]: s["computed_confidence"] for s in data["metadata"]["scores"]}
    assert scores["R1"] == "low"
    assert scores["R2"] == "high"
