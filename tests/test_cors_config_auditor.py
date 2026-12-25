"""Tests for scripts/02_http_web/cors_config_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("cors_config_auditor", ROOT / "scripts/02_http_web/cors_config_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_cors_detects_reflection_null_and_wildcard_creds(tmp_path: Path) -> None:
    inp = tmp_path / "cors.json"
    inp.write_text(
        json.dumps(
            [
                {
                    "url": "https://api.example.test/me",
                    "request_origin": "https://attacker.example",
                    "response_headers": {
                        "Access-Control-Allow-Origin": "https://attacker.example",
                        "Access-Control-Allow-Credentials": "true",
                    },
                },
                {
                    "url": "https://api.example.test/null",
                    "response_headers": {
                        "Access-Control-Allow-Origin": "null",
                        "Access-Control-Allow-Credentials": "true",
                    },
                },
                {
                    "url": "https://api.example.test/star",
                    "response_headers": {
                        "Access-Control-Allow-Origin": "*",
                        "Access-Control-Allow-Credentials": "true",
                    },
                },
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    rc = MOD.main(["--input", str(inp), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "CORS-CROSS-ORIGIN-REFLECTION" in rules
    assert "CORS-NULL-ORIGIN" in rules
    assert "CORS-WILDCARD-CREDENTIALS" in rules
    assert "CORS-MISSING-VARY-ORIGIN" in rules


def test_cors_invalid_json(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert MOD.main(["--input", str(bad)]) == 2
