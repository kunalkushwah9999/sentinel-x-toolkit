"""Tests for scripts/09_validation_evidence/remediation_diff_verifier.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("remediation_diff_verifier", ROOT / "scripts/09_validation_evidence/remediation_diff_verifier.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_remediation_diff_tracks_fix_rate_and_sev_change(tmp_path: Path) -> None:
    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    before.write_text(
        json.dumps(
            {
                "findings": [
                    {"rule_id": "R1", "cwe": "CWE-79", "severity": "high", "target": "a.py:10"},
                    {"rule_id": "R2", "cwe": "CWE-200", "severity": "medium", "target": "b.py:20"},
                ]
            }
        ),
        encoding="utf-8",
    )
    after.write_text(
        json.dumps(
            {
                "findings": [
                    {"rule_id": "R2", "cwe": "CWE-200", "severity": "low", "target": "b.py:20"},
                    {"rule_id": "R3", "cwe": "CWE-89", "severity": "high", "target": "c.py:5"},
                ]
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "diff.json"
    rc = MOD.main(["--before", str(before), "--after", str(after), "--fail-if-open", "--format", "json", "--output", str(out)])
    assert rc == 1
    d = json.loads(out.read_text(encoding="utf-8"))
    assert d["counts"]["resolved"] == 1
    assert d["counts"]["still_open"] == 1
    assert d["counts"]["new_or_regressed"] == 1
    assert d["counts"]["severity_changed"] == 1
    assert d["fix_rate_percent"] == 50.0
