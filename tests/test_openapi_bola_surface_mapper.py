"""Tests for scripts/04_api_openapi/openapi_bola_surface_mapper.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("openapi_bola_surface_mapper", ROOT / "scripts/04_api_openapi/openapi_bola_surface_mapper.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_bola_surface_mapper_resolves_refs_and_flags_nested_int_ids(tmp_path: Path) -> None:
    spec = tmp_path / "openapi.json"
    spec.write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "components": {
                    "parameters": {
                        "OrgId": {"name": "orgId", "in": "path", "schema": {"type": "integer"}}
                    }
                },
                "paths": {
                    "/orgs/{orgId}/docs/{docId}": {
                        "delete": {
                            "security": [{"bearer": []}],
                            "parameters": [
                                {"$ref": "#/components/parameters/OrgId"},
                                {"name": "docId", "in": "path", "schema": {"type": "string", "format": "uuid"}},
                            ],
                            "responses": {"204": {"description": "deleted"}},
                        }
                    },
                    "/invoices/{invoiceId}": {
                        "get": {
                            "parameters": [{"name": "invoiceId", "in": "path", "schema": {"type": "integer"}}],
                            "responses": {"200": {"description": "ok"}},
                        }
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "bola.json"
    rc = MOD.main(["--spec", str(spec), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["metadata"]["candidate_operation_count"] == 2
    assert data["metadata"]["integer_id_operations"] == 2
    assert data["metadata"]["nested_id_operations"] == 1
    rules = {f["rule_id"] for f in data["findings"]}
    assert "BOLA-REVIEW-CANDIDATE" in rules
    assert "BOLA-UNAUTH-OBJECT-OP" in rules
