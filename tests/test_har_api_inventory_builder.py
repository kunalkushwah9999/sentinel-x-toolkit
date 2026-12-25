"""Tests for scripts/04_api_openapi/har_api_inventory_builder.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("har_api_inventory_builder", ROOT / "scripts/04_api_openapi/har_api_inventory_builder.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_har_normalizes_ids_skips_static_and_redacts_tokens(tmp_path: Path) -> None:
    secret_tok = "RawBearerTokenDoNotEmit"
    har = tmp_path / "cap.har"
    har.write_text(
        json.dumps(
            {
                "log": {
                    "entries": [
                        {
                            "request": {
                                "method": "GET",
                                "url": "https://api.example.test/users/42/docs/550e8400-e29b-41d4-a716-446655440000?filter=active",
                                "headers": [{"name": "Authorization", "value": f"Bearer {secret_tok}"}],
                            },
                            "response": {"status": 200},
                        },
                        {
                            "request": {"method": "GET", "url": "https://api.example.test/users/99/docs/550e8400-e29b-41d4-a716-446655440001"},
                            "response": {"status": 404},
                        },
                        {
                            "request": {"method": "GET", "url": "http://legacy.example.test/v1/info", "headers": [{"name": "Authorization", "value": "Basic abcdef"}]},
                            "response": {"status": 200},
                        },
                        {
                            "request": {"method": "GET", "url": "https://cdn.example.test/logo.png"},
                            "response": {"status": 200},
                        },
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "inv.json"
    rc = MOD.main(["--input", str(har), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    raw = out.read_text(encoding="utf-8")
    assert secret_tok not in raw
    assert "abcdef" not in raw
    data = json.loads(raw)
    assert data["metadata"]["skipped_static_entries"] == 1
    assert data["metadata"]["unique_endpoints"] == 2
    eps = {e["path_template"]: e for e in data["metadata"]["endpoints"]}
    assert eps["/users/{id}/docs/{uuid}"]["hits"] == 2
    assert eps["/users/{id}/docs/{uuid}"]["statuses"] == [200, 404]
