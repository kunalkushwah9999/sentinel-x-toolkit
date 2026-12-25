from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/08_source_deps_secrets/osv_batch_response_triager.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_triages_osv_batch_and_elevates_kev_matches(tmp_path: Path) -> None:
    resp = {
        "results": [
            {"vulns": [{"id": "GHSA-1111", "aliases": ["CVE-2024-9999"], "database_specific": {"severity": "MEDIUM"}}]},
            {"vulns": []},
        ]
    }
    queries = {"queries": [{"package": {"name": "demo", "ecosystem": "PyPI"}, "version": "1.0.0"}, {"package": {"name": "clean", "ecosystem": "PyPI"}, "version": "2.0.0"}]}
    kev = {"vulnerabilities": [{"cveID": "CVE-2024-9999"}]}

    rp, qp, kp = tmp_path / "resp.json", tmp_path / "q.json", tmp_path / "kev.json"
    rp.write_text(json.dumps(resp), encoding="utf-8")
    qp.write_text(json.dumps(queries), encoding="utf-8")
    kp.write_text(json.dumps(kev), encoding="utf-8")

    res = _run("--input", str(rp), "--queries", str(qp), "--kev", str(kp), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    f = json.loads(res.stdout)["findings"][0]
    assert f["rule_id"] == "OSV-KEV-MATCH"
    assert f["severity"] == "critical"
    assert f["target"] == "PyPI:demo@1.0.0"
