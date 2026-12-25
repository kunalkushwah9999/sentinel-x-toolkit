from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/10_intel_cwe_risk/owasp_asvs_coverage_mapper.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_rolls_up_findings_by_asvs_chapters(tmp_path: Path) -> None:
    inp = tmp_path / "r.json"
    inp.write_text(
        json.dumps({"findings": [{"rule_id": "R1", "cwe": "CWE-352"}, {"rule_id": "R2", "cwe": "CWE-918"}, {"rule_id": "R3"}]}),
        encoding="utf-8",
    )
    res = _run("--input", str(inp), "--format", "json")
    assert res.returncode == 0
    meta = json.loads(res.stdout)["metadata"]
    assert "V3 Session Management" in meta["asvs_rollup"]
    assert "V13 API and Web Service" in meta["asvs_rollup"]
    assert meta["unmapped_findings"] == 1
