from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/04_api_openapi/openapi_file_upload_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_unauth_upload_and_missing_docs(tmp_path: Path) -> None:
    spec = {
        "openapi": "3.1.0",
        "info": {"title": "u", "version": "1"},
        "paths": {
            "/upload": {
                "post": {
                    "requestBody": {
                        "content": {
                            "multipart/form-data": {
                                "schema": {"type": "object", "properties": {"file": {"type": "string", "format": "binary"}}}
                            }
                        }
                    },
                    "responses": {"200": {"description": "ok"}},
                }
            },
            "/safe-upload": {
                "post": {
                    "security": [{"bearer": []}],
                    "requestBody": {
                        "content": {
                            "multipart/form-data": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"avatar": {"type": "string", "format": "binary", "contentMediaType": "image/png"}},
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "ok"}, "413": {"description": "too large"}, "415": {"description": "bad type"}},
                }
            },
        },
    }
    p = tmp_path / "spec.json"
    p.write_text(json.dumps(spec), encoding="utf-8")
    res = _run("--spec", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    data = json.loads(res.stdout)
    assert data["metadata"]["upload_operations"] == 2
    rules = {f["rule_id"] for f in data["findings"]}
    assert rules == {"UPLOAD-UNAUTH-OP", "UPLOAD-NO-413-DOC", "UPLOAD-NO-415-DOC", "UPLOAD-BINARY-NO-MEDIATYPE"}
    assert not any("/safe-upload" in f["target"] for f in data["findings"])
