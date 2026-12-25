"""Tests for scripts/02_http_web/html_form_security_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("html_form_security_auditor", ROOT / "scripts/02_http_web/html_form_security_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_html_form_auditor(tmp_path: Path) -> None:
    page = tmp_path / "login.html"
    page.write_text(
        """
        <form action="http://app.example.test/login" method="GET">
          <input type="password" name="pw">
        </form>
        <form action="/upload" method="POST">
          <input type="file" name="doc">
        </form>
        <form action="/safe" method="POST">
          <input type="hidden" name="csrf_token" value="xyz">
        </form>
        <a href="https://ext.example.net" target="_blank">Ext</a>
        """,
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    rc = MOD.main(["--input", str(page), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = [f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]]
    assert "FORM-HTTP-ACTION" in rules
    assert "FORM-PASSWORD-VIA-GET" in rules
    assert rules.count("FORM-POST-NO-CSRF-HINT") == 1  # /safe has csrf_token
    assert "FORM-FILE-UPLOAD-NO-ACCEPT" in rules
    assert "HTML-TARGET-BLANK-NO-NOOPENER" in rules
