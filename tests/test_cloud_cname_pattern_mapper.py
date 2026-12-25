from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/01_passive_recon/cloud_cname_pattern_mapper.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_maps_external_providers_as_potential_info_only(tmp_path: Path) -> None:
    csv_f = tmp_path / "cnames.csv"
    csv_f.write_text("host,cname\ndocs.example.test,org.github.io\nshop.example.test,foo.myshopify.com\napp.example.test,lb.example.test\n", encoding="utf-8")
    res = _run("--input", str(csv_f), "--format", "json", "--fail-on-findings")
    assert res.returncode == 0  # All findings are info/potential — never falsely claims takeover!
    data = json.loads(res.stdout)
    assert data["metadata"]["provider_matches"] == 2
    assert all(f["status"] == "potential" and f["severity"] == "info" for f in data["findings"])
