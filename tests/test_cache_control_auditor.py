"""Tests for scripts/02_http_web/cache_control_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("cache_control_auditor", ROOT / "scripts/02_http_web/cache_control_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_cache_control_flags_public_and_cookie(tmp_path: Path) -> None:
    inp = tmp_path / "resp.json"
    inp.write_text(
        json.dumps(
            [
                {
                    "url": "https://app.example.test/api/profile",
                    "authenticated": True,
                    "response_headers": {"Cache-Control": "public, s-maxage=300", "Set-Cookie": "sid=masked"},
                }
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    rc = MOD.main(["--input", str(inp), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "CACHE-PUBLIC-ON-SENSITIVE" in rules
    assert "CACHE-SMAXAGE-ON-SENSITIVE" in rules
    assert "CACHE-SET-COOKIE-RISK" in rules
