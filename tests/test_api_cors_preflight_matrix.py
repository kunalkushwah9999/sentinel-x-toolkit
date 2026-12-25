from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/04_api_openapi/api_cors_preflight_matrix.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_builds_matrix_and_flags_null_reflected_vary_and_wildcards(tmp_path: Path) -> None:
    records = [
        {
            "url": "https://api.example.test/v1/a",
            "origin": "https://evil.example",
            "headers": {
                "Access-Control-Allow-Origin": "https://evil.example",
                "Access-Control-Allow-Credentials": "true",
                "Access-Control-Allow-Methods": "*",
                "Access-Control-Allow-Headers": "*",
                "Access-Control-Max-Age": "172800",
            },
        },
        {
            "url": "https://api.example.test/v1/b",
            "origin": "null",
            "headers": {"Access-Control-Allow-Origin": "null", "Access-Control-Allow-Credentials": "true", "Vary": "Origin"},
        },
    ]
    p = tmp_path / "preflight.json"
    p.write_text(json.dumps(records), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "CORS-MAT-REFLECTED-CREDS",
        "CORS-MAT-MISSING-VARY-ORIGIN",
        "CORS-MAT-WILDCARD-METHODS",
        "CORS-MAT-WILDCARD-HEADERS",
        "CORS-MAT-LONG-MAX-AGE",
        "CORS-MAT-NULL-ORIGIN",
    } <= rules
