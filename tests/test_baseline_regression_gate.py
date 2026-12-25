"""Tests for scripts/09_validation_evidence/baseline_regression_gate.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("baseline_regression_gate", ROOT / "scripts/09_validation_evidence/baseline_regression_gate.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_regression_gate_pass_and_block(tmp_path: Path) -> None:
    base = tmp_path / "base.json"
    curr = tmp_path / "curr.json"
    base.write_text(
        json.dumps({"findings": [{"rule_id": "R1", "cwe": "CWE-79", "severity": "high", "target": "app.py:10"}]}),
        encoding="utf-8",
    )
    # Same finding shifted line number -> passes with --strip-line-numbers
    curr.write_text(
        json.dumps({"findings": [{"rule_id": "R1", "cwe": "CWE-79", "severity": "high", "target": "app.py:25"}]}),
        encoding="utf-8",
    )
    assert MOD.main(["--baseline", str(base), "--current", str(curr), "--strip-line-numbers"]) == 0
    assert MOD.main(["--baseline", str(base), "--current", str(curr)]) == 1

    # Add net-new low vs high threshold
    curr2 = tmp_path / "curr2.json"
    curr2.write_text(
        json.dumps(
            {
                "findings": [
                    {"rule_id": "R1", "cwe": "CWE-79", "severity": "high", "target": "app.py:10"},
                    {"rule_id": "R2", "cwe": "CWE-200", "severity": "low", "target": "api.py:5"},
                ]
            }
        ),
        encoding="utf-8",
    )
    assert MOD.main(["--baseline", str(base), "--current", str(curr2), "--fail-severity", "medium"]) == 0
    assert MOD.main(["--baseline", str(base), "--current", str(curr2), "--fail-severity", "low"]) == 1
