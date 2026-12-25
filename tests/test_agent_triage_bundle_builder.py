from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "agent_triage_bundle_builder.py"


def test_merges_json_and_sarif_dedups_and_scrubs_secrets(tmp_path: Path) -> None:
    secret_tok = "Bearer SuperSecretBearerToken123456"
    r1 = tmp_path / "r1.json"
    r1.write_text(
        json.dumps(
            {
                "tool": "tool_a",
                "findings": [
                    {
                        "rule_id": "R-1",
                        "title": f"Leak {secret_tok}",
                        "severity": "high",
                        "status": "potential",
                        "confidence": "high",
                        "cwe": "CWE-639",
                        "target": "api.py:12",
                        "description": "Missing owner check",
                        "remediation": "Check owner_id",
                    },
                    {
                        "rule_id": "R-INFO",
                        "title": "Low noise",
                        "severity": "info",
                        "status": "informational",
                        "target": "x.py:1",
                    },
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
                        "rule_id": "R-1",
                        "title": "Same finding",
                        "severity": "high",
                        "status": "potential",
                        "confidence": "high",
                        "cwe": "CWE-639",
                        "target": "api.py:12",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    sarif = tmp_path / "r3.sarif"
    sarif.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "sarif_tool"}},
                        "results": [
                            {
                                "ruleId": "S-1",
                                "level": "warning",
                                "message": {"text": "Warn item"},
                                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "web.js"}, "region": {"startLine": 9}}}],
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--input", str(r1), str(r2), str(sarif), "--min-severity", "medium", "--format", "json"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0
    assert "SuperSecretBearerToken123456" not in proc.stdout
    meta = json.loads(proc.stdout)["metadata"]
    assert meta["raw_findings_ingested"] == 4
    assert meta["unique_findings_after_filter"] == 2
    top = meta["review_queue"][0]
    assert top["rule_id"] == "R-1"
    assert sorted(top["tools"]) == ["tool_a", "tool_b"]
    assert top["status"] == "potential"
