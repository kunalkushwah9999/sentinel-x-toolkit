"""Tests for scripts/04_api_openapi/openapi_rate_limit_coverage.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("openapi_rate_limit_coverage", ROOT / "scripts/04_api_openapi/openapi_rate_limit_coverage.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_rate_limit_coverage_metrics(tmp_path: Path) -> None:
    spec = tmp_path / "oa.json"
    spec.write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "paths": {
                    "/auth/login": {"post": {"tags": ["auth"], "responses": {"200": {"description": "ok"}}}},
                    "/items": {
                        "get": {
                            "tags": ["items"],
                            "responses": {
                                "200": {"description": "ok"},
                                "429": {"description": "limited", "headers": {"Retry-After": {"schema": {"type": "integer"}}}},
                            },
                        }
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "rl.json"
    assert MOD.main(["--spec", str(spec), "--format", "json", "--output", str(out), "--fail-on-findings"]) == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["metadata"]["coverage_429_percent"] == 50.0
    assert data["metadata"]["operations_with_rl_headers"] == 1
    assert any(f["rule_id"] == "RL-HIGH-VALUE-MISSING-429" for f in data["findings"])
