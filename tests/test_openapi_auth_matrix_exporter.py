"""Tests for scripts/04_api_openapi/openapi_auth_matrix_exporter.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("openapi_auth_matrix_exporter", ROOT / "scripts/04_api_openapi/openapi_auth_matrix_exporter.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_auth_matrix_csv_and_inconsistent_path_alert(tmp_path: Path) -> None:
    spec = tmp_path / "oa.json"
    spec.write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "paths": {
                    "/items": {
                        "get": {"responses": {"200": {"description": "ok"}}},
                        "post": {"security": [{"oauth2": ["items:write"]}], "responses": {"201": {"description": "created"}}},
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "matrix.json"
    csv_out = tmp_path / "matrix.csv"
    rc = MOD.main(["--spec", str(spec), "--csv-output", str(csv_out), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["metadata"]["authenticated_count"] == 1
    assert data["metadata"]["unauthenticated_count"] == 1
    assert any(f["rule_id"] == "MATRIX-INCONSISTENT-PATH-AUTH" for f in data["findings"])
    assert "items:write" in csv_out.read_text(encoding="utf-8")
