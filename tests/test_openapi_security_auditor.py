"""Tests for scripts/04_api_openapi/openapi_security_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("openapi_security_auditor", ROOT / "scripts/04_api_openapi/openapi_security_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_openapi_detects_key_hygiene_issues(tmp_path: Path) -> None:
    spec_file = tmp_path / "openapi.json"
    spec_file.write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "info": {"title": "Demo", "version": "1.0"},
                "servers": [{"url": "http://api.example.test"}],
                "components": {
                    "securitySchemes": {"queryKey": {"type": "apiKey", "in": "query", "name": "api_key"}},
                    "schemas": {"UserUpdate": {"type": "object", "additionalProperties": True}},
                },
                "paths": {
                    "/admin/users/{id}": {
                        "get": {
                            "deprecated": True,
                            "responses": {
                                "200": {
                                    "description": "ok",
                                    "content": {
                                        "application/json": {
                                            "schema": {"type": "object", "properties": {"password_hash": {"type": "string"}}}
                                        }
                                    },
                                }
                            },
                        }
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    rc = MOD.main(["--spec", str(spec_file), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    rules = {f["rule_id"] for f in data["findings"]}
    assert "API-HTTP-SERVER" in rules
    assert "API-KEY-IN-QUERY" in rules
    assert "API-ADMIN-NO-AUTH" in rules
    assert "API-DEPRECATED-ENDPOINT" in rules
    assert "API-SENSITIVE-RESPONSE-FIELD" in rules
    assert "API-NO-RATE-LIMIT-DOC" in rules
    assert "API-ADDITIONAL-PROPERTIES-TRUE" in rules
    assert len(data["metadata"]["bola_review_candidates"]) == 1


def test_invalid_openapi_root(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
    assert MOD.main(["--spec", str(bad)]) == 2
