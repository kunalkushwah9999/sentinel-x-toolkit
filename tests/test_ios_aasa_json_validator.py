"""Tests for scripts/12_mobile_security/ios_aasa_json_validator.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("ios_aasa_json_validator", ROOT / "scripts/12_mobile_security/ios_aasa_json_validator.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_aasa_modern_and_legacy(tmp_path: Path) -> None:
    f = tmp_path / "apple-app-site-association"
    f.write_text(
        json.dumps(
            {
                "applinks": {
                    "details": [
                        {"appIDs": ["ABCDE12345.com.demo.app"], "components": [{"/": "/*"}]},
                        {"appID": "BAD", "paths": ["*"]},
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "aasa.json"
    assert MOD.main(["--input", str(f), "--format", "json", "--output", str(out), "--fail-on-findings"]) == 1
    rules = {x["rule_id"] for x in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "AASA-BROAD-COMPONENT" in rules
    assert "AASA-BAD-APPID-FORMAT" in rules
    assert "AASA-WILDCARD-PATH" in rules
    assert MOD.main(["--url", "https://app.example.test/.well-known/apple-app-site-association"]) == 3
