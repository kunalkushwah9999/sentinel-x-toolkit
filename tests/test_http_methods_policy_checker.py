"""Tests for scripts/02_http_web/http_methods_policy_checker.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("http_methods_policy_checker", ROOT / "scripts/02_http_web/http_methods_policy_checker.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_http_methods_flags_trace_webdav_and_static_writes(tmp_path: Path) -> None:
    inp = tmp_path / "m.json"
    inp.write_text(
        json.dumps([{"url": "https://app.example.test/", "is_api": False, "headers": {"Allow": "GET, TRACE, PROPFIND, DELETE"}}]),
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    assert MOD.main(["--input", str(inp), "--format", "json", "--output", str(out), "--fail-on-findings"]) == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "HTTP-METHOD-LEGACY" in rules
    assert "HTTP-METHOD-WEBDAV" in rules
    assert "HTTP-METHOD-WRITE-ON-STATIC" in rules
