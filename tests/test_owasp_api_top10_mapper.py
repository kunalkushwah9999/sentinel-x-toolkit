"""Tests for scripts/10_intel_cwe_risk/owasp_api_top10_mapper.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("owasp_api_top10_mapper", ROOT / "scripts/10_intel_cwe_risk/owasp_api_top10_mapper.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_owasp_api_top10_rollup(tmp_path: Path) -> None:
    inp = tmp_path / "f.json"
    inp.write_text(
        json.dumps(
            {
                "findings": [
                    {"rule_id": "BOLA-UNAUTH-OBJECT-OP", "severity": "high"},
                    {"rule_id": "JWT-ALG-NONE", "severity": "critical"},
                    {"rule_id": "API-MASS-ASSIGN-OPEN-SCHEMA", "severity": "medium"},
                    {"rule_id": "WEBHOOK-NO-SIGNATURE-OR-AUTH", "severity": "high"},
                    {"rule_id": "CUSTOM-UNKNOWN", "severity": "low"},
                ]
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "map.json"
    assert MOD.main(["--input", str(inp), "--format", "json", "--output", str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["mapped_count"] == 4
    assert data["unmapped_count"] == 1
    by_cat = {c["category"]: c for c in data["categories"]}
    assert by_cat["API1:2023"]["finding_count"] == 1
    assert by_cat["API2:2023"]["max_severity"] == "critical"
    assert by_cat["API3:2023"]["finding_count"] == 1
    assert by_cat["API10:2023"]["finding_count"] == 1
