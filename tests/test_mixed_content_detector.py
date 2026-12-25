"""Tests for scripts/02_http_web/mixed_content_detector.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("mixed_content_detector", ROOT / "scripts/02_http_web/mixed_content_detector.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_mixed_content_active_passive_and_loopback_skip(tmp_path: Path) -> None:
    page = tmp_path / "page.html"
    page.write_text(
        """
        <script src="http://cdn.example.net/app.js"></script>
        <img src="http://cdn.example.net/pic.png">
        <script src="http://localhost:3000/dev.js"></script>
        <div style="background: url('http://cdn.example.net/bg.jpg')"></div>
        """,
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    rc = MOD.main(["--input", str(page), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    meta = json.loads(out.read_text(encoding="utf-8"))["metadata"]
    assert meta["active_count"] == 1
    assert meta["passive_count"] == 2
