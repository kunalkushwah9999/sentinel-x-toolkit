"""Tests for scripts/09_validation_evidence/finding_deduplicator.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("finding_deduplicator", ROOT / "scripts/09_validation_evidence/finding_deduplicator.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_deduplicates_json_and_ingests_sarif(tmp_path: Path) -> None:
    r1 = tmp_path / "r1.json"
    r1.write_text(
        json.dumps(
            {
                "tool": "tool_a",
                "findings": [
                    {
                        "rule_id": "HDR-HSTS-MISSING",
                        "title": "Missing HSTS",
                        "severity": "medium",
                        "status": "potential",
                        "target": "https://app.example.test/",
                        "description": "d",
                        "remediation": "r",
                        "cwe": "CWE-319",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    r2 = tmp_path / "r2.json"
    r2.write_text(
        json.dumps(
            {
                "tool": "tool_b",
                "findings": [
                    {
                        "rule_id": "HDR-HSTS-MISSING",
                        "title": "Missing HSTS",
                        "severity": "high",
                        "status": "verified",
                        "target": "https://app.example.test",
                        "description": "d2",
                        "remediation": "r2",
                        "cwe": "CWE-319",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    sarif = tmp_path / "scan.sarif"
    sarif.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "demo-sast"}},
                        "results": [
                            {
                                "ruleId": "SAST-001",
                                "level": "warning",
                                "message": {"text": "Potential issue"},
                                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": 12}}}],
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "dedup.json"
    rc = MOD.main(["--input", str(r1), str(r2), str(sarif), "--format", "json", "--output", str(out)])
    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["input_finding_count"] == 3
    assert data["unique_finding_count"] == 2
    assert data["duplicates_collapsed"] == 1
    top = data["findings"][0]
    assert top["severity"] == "high"
    assert top["status"] == "verified"
    assert top["occurrences"] == 2
