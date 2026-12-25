from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "openapi_stateful_link_security_checker.py"


def test_detects_crud_auth_skew_missing_403_and_dangling_link(tmp_path: Path) -> None:
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Orders API", "version": "1.0.0"},
        "paths": {
            "/orders": {
                "post": {
                    "operationId": "createOrder",
                    "security": [{"bearer": []}],
                    "responses": {
                        "201": {
                            "description": "Created",
                            "links": {
                                "BadLink": {"operationId": "doesNotExist"},
                                "GoodLink": {"operationId": "getOrder"},
                            },
                        }
                    },
                }
            },
            "/orders/{id}": {
                "get": {
                    "operationId": "getOrder",
                    "security": [],
                    "responses": {"200": {"description": "OK"}},
                },
                "delete": {
                    "operationId": "deleteOrder",
                    "security": [{"bearer": []}],
                    "responses": {"204": {"description": "Deleted"}},
                },
            },
        },
    }
    p = tmp_path / "openapi.json"
    p.write_text(json.dumps(spec), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--spec", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert "STATEFUL-CRUD-AUTH-SKEW" in ids
    assert "STATEFUL-MISSING-403-404" in ids
    assert "STATEFUL-DANGLING-LINK" in ids


def test_invalid_spec_exits_2(tmp_path: Path) -> None:
    p = tmp_path / "bad.json"
    p.write_text('{"not": "openapi"}', encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--spec", str(p)], capture_output=True, text=True)
    assert proc.returncode == 2
