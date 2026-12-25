"""Tests for scripts/12_mobile_security/mobile_api_endpoint_extractor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("mobile_api_endpoint_extractor", ROOT / "scripts/12_mobile_security/mobile_api_endpoint_extractor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_mobile_api_extraction_and_scope(tmp_path: Path) -> None:
    kt = tmp_path / "Api.kt"
    kt.write_text(
        """
        const val BASE = "https://api.example.test/v1"
        const val BAD = "http://legacy.example.net/v1/login"
        const val EMU = "http://10.0.2.2:8080/dev"
        @POST("/graphql")
        suspend fun query()
        """,
        encoding="utf-8",
    )
    scope = tmp_path / "scope.json"
    scope.write_text(json.dumps({"approved_domains": ["api.example.test"]}), encoding="utf-8")
    out = tmp_path / "mapi.json"
    assert MOD.main(["--input", str(kt), "--scope", str(scope), "--format", "json", "--output", str(out), "--fail-on-findings"]) == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    eps = {e["endpoint"]: e for e in data["metadata"]["endpoints"]}
    assert eps["https://api.example.test/v1"]["in_scope"] is True
    assert eps["http://legacy.example.net/v1/login"]["in_scope"] is False
    cleartext = [f for f in data["findings"] if f["rule_id"] == "MOB-API-CLEARTEXT-URL"]
    assert len(cleartext) == 1  # emulator 10.0.2.2 ignored
