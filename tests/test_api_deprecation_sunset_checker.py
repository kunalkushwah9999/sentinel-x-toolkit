from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/04_api_openapi/api_deprecation_sunset_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_checks_openapi_and_har_sunset_dates(tmp_path: Path) -> None:
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "d", "version": "1"},
        "paths": {
            "/v1/old": {"get": {"deprecated": True, "responses": {"200": {"description": "ok"}}}},
            "/v1/good": {"get": {"deprecated": True, "responses": {"200": {"description": "ok", "headers": {"Deprecation": {}, "Sunset": {}}}}}},
        },
    }
    sp = tmp_path / "api.json"
    sp.write_text(json.dumps(spec), encoding="utf-8")
    r1 = _run("--input", str(sp), "--format", "json", "--fail-on-findings")
    assert r1.returncode == 1
    assert {f["rule_id"] for f in json.loads(r1.stdout)["findings"]} == {"DEP-NO-HEADERS"}

    har = {
        "log": {
            "entries": [
                {
                    "request": {"url": "https://api.example.test/v1/old"},
                    "response": {"status": 200, "headers": [{"name": "Sunset", "value": "Wed, 01 Jan 2020 00:00:00 GMT"}]},
                }
            ]
        }
    }
    hp = tmp_path / "old.har"
    hp.write_text(json.dumps(har), encoding="utf-8")
    r2 = _run("--input", str(hp), "--format", "json", "--fail-on-findings")
    assert r2.returncode == 1
    assert any(f["rule_id"] == "DEP-PAST-SUNSET-STILL-LIVE" for f in json.loads(r2.stdout)["findings"])
