"""Tests for scripts/02_http_web/clickjacking_defense_checker.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("clickjacking_defense_checker", ROOT / "scripts/02_http_web/clickjacking_defense_checker.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_clickjacking_conflicts_and_deprecated(tmp_path: Path) -> None:
    hdrs = tmp_path / "h.json"
    hdrs.write_text(
        json.dumps(
            {
                "X-Frame-Options": "DENY",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors https://partner.example.test http://bad.example.test",
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "cj.json"
    assert MOD.main(["--input", str(hdrs), "--format", "json", "--output", str(out), "--fail-on-findings"]) == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "FRAME-FA-HTTP-ORIGIN" in rules
    assert "FRAME-HEADER-CONFLICT" in rules

    dep = tmp_path / "dep.json"
    dep.write_text(json.dumps({"X-Frame-Options": "ALLOW-FROM https://x.test"}), encoding="utf-8")
    out2 = tmp_path / "dep_out.json"
    assert MOD.main(["--input", str(dep), "--format", "json", "--output", str(out2), "--fail-on-findings"]) == 1
    assert any(f["rule_id"] == "FRAME-XFO-ALLOW-FROM-DEPRECATED" for f in json.loads(out2.read_text(encoding="utf-8"))["findings"])
