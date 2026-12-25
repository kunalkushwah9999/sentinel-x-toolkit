from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/09_validation_evidence/false_positive_suppression_manager.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_suppresses_valid_keeps_expired_and_flags_invalid_rules(tmp_path: Path) -> None:
    rep = {
        "findings": [
            {"rule_id": "R1", "target": "app.example.test/a", "severity": "low", "title": "suppressed"},
            {"rule_id": "R2", "target": "app.example.test/b", "severity": "high", "title": "expired keeps"},
        ]
    }
    supp = {
        "suppressions": [
            {"rule_id": "R1", "target": "app.example.test/*", "reason": "verified benign", "owner": "appsec", "expires_at": "2099-01-01T00:00:00Z"},
            {"rule_id": "R2", "target": "*", "reason": "old exception", "owner": "appsec", "expires_at": "2020-01-01T00:00:00Z"},
            {"rule_id": "R3", "reason": "", "owner": "", "expires_at": "2099-01-01T00:00:00Z"},
        ]
    }
    rp, sp = tmp_path / "rep.json", tmp_path / "supp.json"
    rp.write_text(json.dumps(rep), encoding="utf-8")
    sp.write_text(json.dumps(supp), encoding="utf-8")

    res = _run("--findings", str(rp), "--suppressions", str(sp), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    data = json.loads(res.stdout)
    assert data["metadata"]["suppressed_count"] == 1
    assert data["metadata"]["expired_rules"] == 1
    assert data["metadata"]["invalid_rules"] == 1
    rules = {f["rule_id"] for f in data["findings"]}
    assert rules == {"R2", "SUPP-EXPIRED-RULE", "SUPP-INVALID-RULE"}
