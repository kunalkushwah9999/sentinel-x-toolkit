"""Tests for scripts/10_intel_cwe_risk/cwe_risk_prioritizer.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("cwe_risk_prioritizer", ROOT / "scripts/10_intel_cwe_risk/cwe_risk_prioritizer.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_cwe_enrichment_and_kev_boost(tmp_path: Path) -> None:
    findings = tmp_path / "findings.json"
    findings.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "rule_id": "R-LOW",
                        "severity": "low",
                        "confidence": "medium",
                        "status": "potential",
                        "target": "a",
                        "cwe": "CWE-200",
                    },
                    {
                        "rule_id": "R-KEV",
                        "severity": "high",
                        "confidence": "high",
                        "status": "verified",
                        "target": "b",
                        "cwe": "CWE-798",
                        "cve": "CVE-2025-0001",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    kev = tmp_path / "kev.json"
    kev.write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2025-0001"}]}), encoding="utf-8")
    out = tmp_path / "ranked.json"
    rc = MOD.main(
        ["--input", str(findings), "--kev", str(kev), "--exposure", "internet", "--format", "json", "--output", str(out), "--fail-on-findings"]
    )
    assert rc == 1
    ranked = json.loads(out.read_text(encoding="utf-8"))["findings"]
    assert ranked[0]["rule_id"] == "R-KEV"
    assert ranked[0]["cisa_kev_match"] is True
    assert ranked[0]["priority_tier"] == "P0-immediate"
    assert ranked[0]["cwe_enrichment"]["name"] == "Use of Hard-coded Credentials"
