"""Tests for scripts/02_http_web/hsts_preload_checker.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("hsts_preload_checker", ROOT / "scripts/02_http_web/hsts_preload_checker.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_hsts_eligible(tmp_path: Path) -> None:
    out = tmp_path / "ok.json"
    rc = MOD.main(["--header", "max-age=63072000; includeSubDomains; preload", "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["metadata"]["preload_eligible_header"] is True
    assert data["findings"] == []


def test_hsts_disabled_and_missing_directives(tmp_path: Path) -> None:
    out = tmp_path / "bad.json"
    rc = MOD.main(["--header", "max-age=0; weirdflag", "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "HSTS-DISABLED" in rules
    assert "HSTS-MISSING-SUBDOMAINS" in rules
    assert "HSTS-MISSING-PRELOAD" in rules
    assert "HSTS-UNKNOWN-DIRECTIVE" in rules
