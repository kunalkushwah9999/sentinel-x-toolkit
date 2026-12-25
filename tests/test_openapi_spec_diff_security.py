"""Tests for scripts/04_api_openapi/openapi_spec_diff_security.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("openapi_spec_diff_security", ROOT / "scripts/04_api_openapi/openapi_spec_diff_security.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_openapi_diff_flags_regressions(tmp_path: Path) -> None:
    old = tmp_path / "old.json"
    new = tmp_path / "new.json"
    old.write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "paths": {
                    "/v1/orders": {
                        "get": {
                            "security": [{"bearer": []}],
                            "responses": {
                                "200": {"content": {"application/json": {"schema": {"properties": {"id": {"type": "string"}}}}}},
                                "429": {"description": "rate limited"},
                            },
                        }
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    new.write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "paths": {
                    "/v1/orders": {
                        "get": {
                            "security": [],
                            "responses": {
                                "200": {
                                    "content": {
                                        "application/json": {
                                            "schema": {"properties": {"id": {"type": "string"}, "access_token": {"type": "string"}}}
                                        }
                                    }
                                }
                            },
                        }
                    },
                    "/v1/debug": {"get": {"responses": {"200": {"description": "ok"}}}},
                },
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "diff.json"
    rc = MOD.main(["--old", str(old), "--new", str(new), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "APIDIFF-AUTH-REMOVED" in rules
    assert "APIDIFF-429-REMOVED" in rules
    assert "APIDIFF-ADDED-SENSITIVE-FIELD" in rules
    assert "APIDIFF-NEW-UNAUTH-OP" in rules
