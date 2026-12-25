from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/01_passive_recon/subdomain_exposure_diff.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_diffs_txt_and_json_snapshots_with_scope_and_risk_labels(tmp_path: Path) -> None:
    base = tmp_path / "base.txt"
    base.write_text("https://app.example.test/\nwww.example.test\nold.example.test\n", encoding="utf-8")
    curr = tmp_path / "curr.json"
    curr.write_text(json.dumps({"metadata": {"assets": [{"host": "APP.EXAMPLE.TEST"}, {"host": "staging-admin.example.test"}, {"host": "new.other.test"}]}}), encoding="utf-8")
    scope = tmp_path / "scope.json"
    scope.write_text(json.dumps({"approved_domains": ["*.example.test"], "approved_ports": [443], "approved_protocols": ["https"], "permitted_categories": ["http_headers"]}), encoding="utf-8")

    res = _run("--baseline", str(base), "--current", str(curr), "--scope", str(scope), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    data = json.loads(res.stdout)
    assert data["metadata"]["added_count"] == 2
    assert data["metadata"]["removed_count"] == 2
    rules = {f["target"]: f["rule_id"] for f in data["findings"]}
    assert rules["staging-admin.example.test"] == "RECON-NEW-SUBDOMAIN-RISK-LABEL"
    assert rules["new.other.test"] == "RECON-NEW-SUBDOMAIN-OOS"


def test_missing_file_returns_2(tmp_path: Path) -> None:
    assert _run("--baseline", str(tmp_path / "a.txt"), "--current", str(tmp_path / "b.txt")).returncode == 2
