"""Tests for scripts/02_http_web/iframe_sandbox_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("iframe_sandbox_auditor", ROOT / "scripts/02_http_web/iframe_sandbox_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_iframe_sandbox_audit(tmp_path: Path) -> None:
    page = tmp_path / "f.html"
    page.write_text(
        '<iframe src="http://ext.example.net/a"></iframe>\n'
        '<iframe src="https://app.example.test/b" sandbox="allow-scripts allow-same-origin allow-top-navigation" allow="camera; microphone"></iframe>\n',
        encoding="utf-8",
    )
    out = tmp_path / "if.json"
    assert MOD.main(["--input", str(page), "--format", "json", "--output", str(out), "--fail-on-findings"]) == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "IFRAME-HTTP-SRC" in rules
    assert "IFRAME-MISSING-SANDBOX" in rules
    assert "IFRAME-SANDBOX-ESCAPE-COMBO" in rules
    assert "IFRAME-TOP-NAV" in rules
    assert "IFRAME-BROAD-ALLOW" in rules
