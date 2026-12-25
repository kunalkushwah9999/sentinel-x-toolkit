"""Tests for scripts/02_http_web/sri_integrity_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("sri_integrity_auditor", ROOT / "scripts/02_http_web/sri_integrity_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_sri_detects_missing_and_insecure_resources(tmp_path: Path) -> None:
    html = tmp_path / "index.html"
    html.write_text(
        """
        <html><head>
          <script src="/static/local.js"></script>
          <script src="https://app.example.test/app.js"></script>
          <script src="http://cdn.example.net/lib.js"></script>
          <link rel="stylesheet" href="https://cdn.example.net/style.css" integrity="sha384-abcd1234==">
        </head></html>
        """,
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    rc = MOD.main(["--input", str(html), "--own-host", "app.example.test", "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "SRI-INSECURE-EXTERNAL-URL" in rules
    assert "SRI-MISSING-INTEGRITY" in rules
    assert "SRI-MISSING-CROSSORIGIN" in rules
    assert json.loads(out.read_text(encoding="utf-8"))["metadata"]["external_resources"] == 2
