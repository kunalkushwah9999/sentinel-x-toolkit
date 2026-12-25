from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/10_intel_cwe_risk/epss_csv_enricher.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_enriches_cves_and_skips_epss_comment_header(tmp_path: Path) -> None:
    cves = tmp_path / "cves.txt"
    cves.write_text("CVE-2024-0001\nCVE-2024-0002\nCVE-2024-9999\n", encoding="utf-8")
    epss = tmp_path / "epss.csv"
    epss.write_text(
        "#model_version:v2023.03.01,score_date:2026-12-01T00:00:00+0000\n"
        "cve,epss,percentile\n"
        "CVE-2024-0001,0.75,0.99\n"
        "CVE-2024-0002,0.02,0.35\n",
        encoding="utf-8",
    )
    res = _run("--cves", str(cves), "--epss", str(epss), "--threshold", "0.1", "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    data = json.loads(res.stdout)
    assert data["metadata"]["unmatched_cves"] == ["CVE-2024-9999"]
    assert data["findings"][0]["target"] == "CVE-2024-0001"
    assert data["findings"][0]["severity"] == "critical"
