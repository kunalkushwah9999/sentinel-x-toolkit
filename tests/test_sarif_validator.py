"""Tests for scripts/09_validation_evidence/sarif_validator.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("sarif_validator", ROOT / "scripts/09_validation_evidence/sarif_validator.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_sarif_validator_valid_and_invalid(tmp_path: Path) -> None:
    good = tmp_path / "good.sarif"
    good.write_text(
        json.dumps(
            {
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "sentinel-x", "rules": [{"id": "R1"}]}},
                        "results": [
                            {
                                "ruleId": "R1",
                                "level": "warning",
                                "message": {"text": "Found issue"},
                                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 3}}}],
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    assert MOD.main(["--input", str(good)]) == 0

    bad = tmp_path / "bad.sarif"
    bad.write_text(
        json.dumps(
            {
                "version": "2.0.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "x", "rules": [{"id": "R1"}, {"id": "R1"}]}},
                        "results": [
                            {
                                "ruleId": "R2",
                                "level": "bogus",
                                "message": {},
                                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 0}}}],
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "res.json"
    assert MOD.main(["--input", str(bad), "--format", "json", "--output", str(out)]) == 1
    res = json.loads(out.read_text(encoding="utf-8"))
    assert res["valid"] is False
    assert len(res["errors"]) >= 4
