from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/10_intel_cwe_risk/capec_mapping_helper.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_maps_cwes_with_curated_table(tmp_path: Path) -> None:
    inp = tmp_path / "r.json"
    inp.write_text(json.dumps({"findings": [{"cwe": "CWE-79"}, {"cwe": "CWE-918"}, {"cwe": "CWE-9999"}]}), encoding="utf-8")
    res = _run("--input", str(inp), "--format", "json")
    assert res.returncode == 0
    meta = json.loads(res.stdout)["metadata"]
    assert meta["mapped_count"] == 2
    assert meta["unmapped_cwes"] == ["CWE-9999"]
    assert "CAPEC-664" in meta["capec_mappings"]["CWE-918"][0]
