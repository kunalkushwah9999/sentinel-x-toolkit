from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/09_validation_evidence/finding_sla_tracker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_overdue_due_soon_and_missing_ts(tmp_path: Path) -> None:
    rep = {
        "findings": [
            {"rule_id": "C1", "severity": "critical", "target": "a", "first_seen": "2026-12-01T00:00:00Z"},
            {"rule_id": "H1", "severity": "high", "target": "b", "first_seen": "2026-11-30T00:00:00Z"},
            {"rule_id": "M1", "severity": "medium", "target": "c"},
            {"rule_id": "L1", "severity": "low", "target": "d", "state": "resolved"},
        ]
    }
    p = tmp_path / "f.json"
    p.write_text(json.dumps(rep), encoding="utf-8")
    res = _run("--input", str(p), "--as-of", "2026-12-25T00:00:00Z", "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert rules == {"SLA-OVERDUE", "SLA-DUE-SOON", "SLA-MISSING-TIMESTAMP"}
