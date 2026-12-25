from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/04_api_openapi/api_error_schema_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_internal_error_fields_loose_schema_and_missing_err(tmp_path: Path) -> None:
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "err", "version": "1"},
        "paths": {
            "/a": {
                "get": {
                    "responses": {
                        "500": {
                            "description": "fail",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "additionalProperties": True,
                                        "properties": {"stackTrace": {"type": "string"}, "sql": {"type": "string"}},
                                    }
                                }
                            },
                        }
                    }
                }
            },
            "/b": {"get": {"responses": {"200": {"description": "ok"}}}},
        },
    }
    p = tmp_path / "err.json"
    p.write_text(json.dumps(spec), encoding="utf-8")
    res = _run("--spec", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"API-ERR-INTERNAL-FIELD", "API-ERR-LOOSE-SCHEMA", "API-ERR-UNDOCUMENTED-OPS"} <= rules
