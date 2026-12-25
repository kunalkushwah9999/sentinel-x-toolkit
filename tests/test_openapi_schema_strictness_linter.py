"""Tests for scripts/04_api_openapi/openapi_schema_strictness_linter.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("openapi_schema_strictness_linter", ROOT / "scripts/04_api_openapi/openapi_schema_strictness_linter.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_schema_strictness_bounds(tmp_path: Path) -> None:
    spec = tmp_path / "oa.json"
    spec.write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "components": {
                    "schemas": {
                        "Loose": {
                            "type": "object",
                            "properties": {
                                "bio": {"type": "string"},
                                "count": {"type": "integer"},
                                "tags": {"type": "array", "items": {"type": "string", "maxLength": 20}},
                                "id": {"type": "string", "format": "uuid"},
                            },
                        },
                        "Strict": {
                            "type": "object",
                            "additionalProperties": False,
                            "properties": {"code": {"type": "string", "maxLength": 10}},
                        },
                    }
                },
                "paths": {},
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "sc.json"
    assert MOD.main(["--spec", str(spec), "--format", "json", "--output", str(out), "--fail-on-findings"]) == 1
    findings = json.loads(out.read_text(encoding="utf-8"))["findings"]
    rules = {f["rule_id"] for f in findings}
    assert "SCHEMA-OBJECT-ADDITIONAL-PROPS" in rules
    assert "SCHEMA-STRING-UNBOUNDED" in rules
    assert "SCHEMA-NUMBER-UNBOUNDED" in rules
    assert "SCHEMA-ARRAY-UNBOUNDED" in rules
    assert not any("Strict" in f["target"] for f in findings)
