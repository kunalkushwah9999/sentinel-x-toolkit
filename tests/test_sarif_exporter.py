"""Tests for scripts/09_validation_evidence/sarif_exporter.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("sarif_exporter", ROOT / "scripts/09_validation_evidence/sarif_exporter.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_sarif_export_round_trip(tmp_path: Path) -> None:
    inp = tmp_path / "report.json"
    inp.write_text(
        json.dumps(
            {
                "tool": "demo",
                "version": "0.1.0",
                "findings": [
                    {
                        "rule_id": "PY-AST-EVAL-EXEC",
                        "title": "Dynamic eval",
                        "severity": "high",
                        "status": "potential",
                        "target": "app.py:42",
                        "description": "eval found",
                        "remediation": "remove eval",
                        "cwe": "CWE-95",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "out.sarif"
    rc = MOD.main(["--input", str(inp), "--output", str(out)])
    assert rc == 0
    sarif = json.loads(out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    res = sarif["runs"][0]["results"][0]
    assert res["level"] == "error"
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app.py"
    assert res["locations"][0]["physicalLocation"]["region"]["startLine"] == 42
