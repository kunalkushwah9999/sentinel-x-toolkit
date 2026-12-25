"""Tests for scripts/02_http_web/content_type_consistency_checker.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("content_type_consistency_checker", ROOT / "scripts/02_http_web/content_type_consistency_checker.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_content_type_mismatch_detection(tmp_path: Path) -> None:
    inp = tmp_path / "ct.json"
    inp.write_text(
        json.dumps(
            [
                {"url": "https://api.example.test/data", "headers": {"Content-Type": "text/html"}, "body": '{"user": "alice"}'},
                {"url": "https://api.example.test/err", "headers": {"Content-Type": "application/json"}, "body": "<!doctype html><html>Error</html>"},
                {"url": "https://api.example.test/empty", "status": 204, "headers": {}, "body": ""},
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    assert MOD.main(["--input", str(inp), "--format", "json", "--output", str(out), "--fail-on-findings"]) == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "MIME-MISSING-CHARSET" in rules
    assert "MIME-MISSING-NOSNIFF" in rules
    assert "MIME-JSON-AS-TEXT-OR-HTML" in rules
    assert "MIME-HTML-AS-JSON" in rules
