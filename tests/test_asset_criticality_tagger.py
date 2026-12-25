from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/01_passive_recon/asset_criticality_tagger.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_tags_tiers_and_flags_tier0_nonprod(tmp_path: Path) -> None:
    assets = tmp_path / "assets.txt"
    assets.write_text("auth.example.test\nadmin-staging.example.test\nblog.example.test\n", encoding="utf-8")
    res = _run("--assets", str(assets), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    data = json.loads(res.stdout)
    by_host = {a["asset"]: a for a in data["metadata"]["assets"]}
    assert by_host["auth.example.test"]["tier"] == "tier0"
    assert by_host["admin-staging.example.test"]["env"] == "non-prod"
    assert by_host["blog.example.test"]["tier"] == "tier3"
    assert any(f["rule_id"] == "ASSET-TIER0-NONPROD" for f in data["findings"])
