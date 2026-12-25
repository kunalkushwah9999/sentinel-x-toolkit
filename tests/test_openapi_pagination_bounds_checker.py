from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/04_api_openapi/openapi_pagination_bounds_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_missing_unbounded_and_high_limits(tmp_path: Path) -> None:
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "paths": {
            "/no-param": {"get": {"responses": {"200": {"content": {"application/json": {"schema": {"type": "array", "items": {"type": "string"}}}}}}}},
            "/no-max": {
                "get": {
                    "parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer"}}],
                    "responses": {"200": {"content": {"application/json": {"schema": {"type": "object", "properties": {"data": {"type": "array"}}}}}}},
                }
            },
            "/high-max": {
                "get": {
                    "parameters": [{"name": "pageSize", "in": "query", "schema": {"type": "integer", "maximum": 5000}}],
                    "responses": {"200": {"content": {"application/json": {"schema": {"type": "array"}}}}},
                }
            },
            "/good": {
                "get": {
                    "parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer", "maximum": 50}}],
                    "responses": {"200": {"content": {"application/json": {"schema": {"type": "array"}}}}},
                }
            },
        },
    }
    p = tmp_path / "api.json"
    p.write_text(json.dumps(spec), encoding="utf-8")
    res = _run("--spec", str(p), "--max-limit", "100", "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    data = json.loads(res.stdout)
    assert data["metadata"]["collection_endpoints"] == 4
    rules = {f["rule_id"] for f in data["findings"]}
    assert rules == {"PAGE-MISSING-LIMIT-PARAM", "PAGE-LIMIT-NO-MAXIMUM", "PAGE-LIMIT-TOO-HIGH"}
    assert not any(f["target"] == "GET /good" for f in data["findings"])
