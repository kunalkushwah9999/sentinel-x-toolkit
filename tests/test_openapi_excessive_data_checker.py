from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/04_api_openapi/openapi_excessive_data_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_resolves_refs_handles_cycles_and_flags_sensitive_and_wide_dtos(tmp_path: Path) -> None:
    wide_props = {f"field_{i}": {"type": "string"} for i in range(27)}
    wide_props["password_hash"] = {"type": "string"}
    wide_props["self"] = {"$ref": "#/components/schemas/User"}
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "components": {"schemas": {"User": {"type": "object", "properties": wide_props}}},
        "paths": {
            "/users": {
                "get": {
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {"application/json": {"schema": {"type": "array", "items": {"$ref": "#/components/schemas/User"}}}},
                        }
                    }
                }
            },
            "/ping": {"get": {"responses": {"200": {"description": "ok"}}}},
        },
    }
    p = tmp_path / "openapi.json"
    p.write_text(json.dumps(spec), encoding="utf-8")
    res = _run("--spec", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"API-EXCESSIVE-SENSITIVE-PROP", "API-WIDE-RESPONSE-DTO", "API-RESPONSE-NO-SCHEMA"} <= rules


def test_invalid_spec_exits_2(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
    assert _run("--spec", str(bad)).returncode == 2
