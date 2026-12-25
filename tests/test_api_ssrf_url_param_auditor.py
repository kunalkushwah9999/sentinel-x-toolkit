from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/04_api_openapi/api_ssrf_url_param_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_ssrf_params_and_body_fields_skipping_enums(tmp_path: Path) -> None:
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "s", "version": "1"},
        "paths": {
            "/import": {
                "post": {
                    "parameters": [
                        {"name": "callback_url", "in": "query", "schema": {"type": "string", "format": "uri"}},
                        {"name": "provider_url", "in": "query", "schema": {"type": "string", "enum": ["https://a.test"]}},
                    ],
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"webhook_url": {"type": "string"}},
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    }
    p = tmp_path / "api.json"
    p.write_text(json.dumps(spec), encoding="utf-8")
    res = _run("--spec", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    data = json.loads(res.stdout)
    assert data["metadata"]["ssrf_candidates"] == 2
    rules = {f["rule_id"] for f in data["findings"]}
    assert rules == {"API-SSRF-PARAM-REVIEW", "API-SSRF-BODY-FIELD-REVIEW"}
