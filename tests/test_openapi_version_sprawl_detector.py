from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/04_api_openapi/openapi_version_sprawl_detector.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_version_auth_skew_deprecated_and_shadow_routes(tmp_path: Path) -> None:
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "sprawl", "version": "2"},
        "paths": {
            "/v1/users": {"get": {"deprecated": True, "responses": {"200": {"description": "ok"}}}},
            "/v2/users": {"get": {"security": [{"bearer": []}], "responses": {"200": {"description": "ok"}}}},
            "/internal/debug/stats": {"get": {"responses": {"200": {"description": "ok"}}}},
        },
    }
    p = tmp_path / "spec.json"
    p.write_text(json.dumps(spec), encoding="utf-8")
    res = _run("--spec", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"API-VERSION-AUTH-SKEW", "API-DEPRECATED-NO-SUNSET", "API-SHADOW-ROUTE-INDICATOR"} <= rules
