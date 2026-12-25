"""Tests for scripts/04_api_openapi/openapi_mass_assignment_checker.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("openapi_mass_assignment_checker", ROOT / "scripts/04_api_openapi/openapi_mass_assignment_checker.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_mass_assignment_handles_refs_cycles_and_readonly(tmp_path: Path) -> None:
    spec = tmp_path / "oa.json"
    spec.write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "components": {
                    "schemas": {
                        "UserUpdate": {
                            "type": "object",
                            "additionalProperties": True,
                            "properties": {
                                "display_name": {"type": "string"},
                                "is_admin": {"type": "boolean"},
                                "created_at": {"type": "string", "readOnly": True},
                                "parent": {"$ref": "#/components/schemas/UserUpdate"},
                            },
                        }
                    }
                },
                "paths": {
                    "/users/me": {
                        "patch": {
                            "requestBody": {
                                "content": {
                                    "application/json": {"schema": {"$ref": "#/components/schemas/UserUpdate"}}
                                }
                            },
                            "responses": {"200": {"description": "ok"}},
                        }
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "ma.json"
    rc = MOD.main(["--spec", str(spec), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    findings = json.loads(out.read_text(encoding="utf-8"))["findings"]
    assert any("is_admin" in f["title"] for f in findings)
    assert not any("created_at" in f["title"] for f in findings)
    assert any(f["rule_id"] == "API-MASS-ASSIGN-OPEN-SCHEMA" for f in findings)
