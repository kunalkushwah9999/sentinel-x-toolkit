from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "api_version_shadow_route_diff_auditor.py"


def test_detects_auth_removed_new_unauth_and_dropped_429(tmp_path: Path) -> None:
    v1 = {
        "openapi": "3.0.3",
        "info": {"title": "A", "version": "1"},
        "paths": {
            "/users": {
                "get": {"security": [{"bearer": []}], "responses": {"200": {}, "429": {}}}
            }
        },
    }
    v2 = {
        "openapi": "3.0.3",
        "info": {"title": "A", "version": "2"},
        "paths": {
            "/users": {"get": {"security": [], "responses": {"200": {}}}},
            "/internal/debug": {"get": {"responses": {"200": {}}}},
        },
    }
    bp, cp = tmp_path / "v1.json", tmp_path / "v2.json"
    bp.write_text(json.dumps(v1), encoding="utf-8")
    cp.write_text(json.dumps(v2), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--baseline", str(bp), "--current", str(cp), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {"APIDIFF-AUTH-REMOVED", "APIDIFF-429-REMOVED", "APIDIFF-NEW-UNAUTH-ROUTE"}.issubset(ids)
