from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/10_intel_cwe_risk/cvss_json_summary_stats.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_summarizes_nvd_v2_json_distributions(tmp_path: Path) -> None:
    nvd = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2026-0001",
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
                    "weaknesses": [{"description": [{"value": "CWE-78"}]}],
                }
            },
            {
                "cve": {
                    "id": "CVE-2026-0002",
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 5.4, "baseSeverity": "MEDIUM"}}]},
                    "weaknesses": [{"description": [{"value": "CWE-79"}]}],
                }
            },
        ]
    }
    p = tmp_path / "nvd.json"
    p.write_text(json.dumps(nvd), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json")
    assert res.returncode == 0
    meta = json.loads(res.stdout)["metadata"]
    assert meta["severity_distribution"] == {"CRITICAL": 1, "MEDIUM": 1}
    assert meta["cvss_stats"]["mean"] == 7.6
    assert meta["top_cwes"]["CWE-78"] == 1
