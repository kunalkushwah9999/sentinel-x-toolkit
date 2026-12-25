from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/10_intel_cwe_risk/advisory_dedup_aggregator.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_clusters_overlapping_nvd_osv_and_kev_aliases(tmp_path: Path) -> None:
    osv = tmp_path / "osv.json"
    osv.write_text(json.dumps([{"id": "GHSA-aaaa", "aliases": ["CVE-2026-1234"], "severity": "medium", "summary": "Issue A"}]), encoding="utf-8")
    nvd = tmp_path / "nvd.json"
    nvd.write_text(json.dumps({"vulnerabilities": [{"cve": {"id": "CVE-2026-1234", "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "HIGH"}}]}}}]}), encoding="utf-8")
    res = _run("--inputs", str(osv), str(nvd), "--format", "json")
    assert res.returncode == 0
    meta = json.loads(res.stdout)["metadata"]
    assert meta["unique_clusters"] == 1
    assert meta["duplicates_collapsed"] == 1
    adv = meta["advisories"][0]
    assert adv["canonical_id"] == "CVE-2026-1234"
    assert adv["severity"] == "high"
