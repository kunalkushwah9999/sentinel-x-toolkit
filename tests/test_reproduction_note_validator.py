from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/09_validation_evidence/reproduction_note_validator.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_validates_draft_fields_and_catches_unredacted_secrets(tmp_path: Path) -> None:
    draft = {
        "title": "Sample Draft",
        "severity": "urgent",
        "summary": "Authorization: Bearer REAL_BEARER_SECRET_1234567890",
        "reproduction_steps": ["only one step"],
    }
    p = tmp_path / "draft.json"
    p.write_text(json.dumps(draft), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    assert "REAL_BEARER_SECRET_1234567890" not in res.stdout
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"NOTE-MISSING-FIELD", "NOTE-INVALID-SEVERITY", "NOTE-MISSING-CWE", "NOTE-INSUFFICIENT-STEPS", "NOTE-UNREDACTED-SECRET"} <= rules
