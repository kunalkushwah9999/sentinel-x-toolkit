from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/01_passive_recon/scope_overlap_detector.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_overlaps_conflicts_and_self_contradictions(tmp_path: Path) -> None:
    pa = tmp_path / "a.json"
    pb = tmp_path / "b.json"
    pa.write_text(json.dumps({"approved_domains": ["*.example.test", "dup.example.test"], "excluded_domains": ["dup.example.test"], "approved_cidrs": ["203.0.113.0/24"], "approved_ports": [443], "approved_protocols": ["https"], "permitted_categories": ["http_headers"]}), encoding="utf-8")
    pb.write_text(json.dumps({"approved_domains": ["api.example.test"], "excluded_domains": ["admin.example.test"], "approved_cidrs": ["203.0.113.128/25"], "approved_ports": [443], "approved_protocols": ["https"], "permitted_categories": ["http_headers"]}), encoding="utf-8")

    res = _run("--scopes", str(pa), str(pb), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"SCOPE-SELF-CONTRADICTION", "SCOPE-CROSS-DOMAIN-OVERLAP", "SCOPE-APPROVED-VS-EXCLUDED", "SCOPE-IP-CIDR-OVERLAP"} <= rules
