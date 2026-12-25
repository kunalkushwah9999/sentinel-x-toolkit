from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/10_intel_cwe_risk/executive_metrics_generator.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_computes_verified_pct_and_mttr(tmp_path: Path) -> None:
    p = tmp_path / "r.json"
    p.write_text(
        json.dumps({
            "findings": [
                {"severity": "high", "status": "verified", "cwe": "CWE-79", "target": "a", "first_seen": "2026-12-01T00:00:00Z", "resolved_at": "2026-12-11T00:00:00Z"},
                {"severity": "medium", "status": "potential", "cwe": "CWE-79", "target": "a", "first_seen": "2026-12-01T00:00:00Z", "resolved_at": "2026-12-21T00:00:00Z"},
            ]
        }),
        encoding="utf-8",
    )
    res = _run("--input", str(p), "--format", "json")
    assert res.returncode == 0
    kpis = json.loads(res.stdout)["metadata"]["kpis"]
    assert kpis["verified_pct"] == 50.0
    assert kpis["mttr_days"] == 15.0
    assert kpis["top_cwes"]["CWE-79"] == 2
