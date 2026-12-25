from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/05_auth_session/logout_revocation_contract_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_get_logout_missing_auth_and_missing_401(tmp_path: Path) -> None:
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "auth", "version": "1"},
        "paths": {
            "/auth/login": {"post": {"responses": {"200": {"description": "ok"}}}},
            "/auth/logout": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/oauth/revoke": {"post": {"responses": {"200": {"description": "ok"}}}},
            "/me": {"get": {"security": [{"bearer": []}], "responses": {"200": {"description": "ok"}}}},
        },
    }
    p = tmp_path / "spec.json"
    p.write_text(json.dumps(spec), encoding="utf-8")
    res = _run("--spec", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"SESSION-LOGOUT-GET-METHOD", "SESSION-REVOKE-NO-AUTH", "SESSION-AUTH-OPS-MISSING-401-DOC"} <= rules


def test_flags_missing_logout_altogether(tmp_path: Path) -> None:
    spec = {"openapi": "3.0.3", "info": {"title": "a", "version": "1"}, "paths": {"/login": {"post": {"responses": {"200": {"description": "ok"}}}}}}
    p = tmp_path / "nologout.json"
    p.write_text(json.dumps(spec), encoding="utf-8")
    res = _run("--spec", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    assert any(f["rule_id"] == "SESSION-MISSING-LOGOUT-OR-REVOKE" for f in json.loads(res.stdout)["findings"])
