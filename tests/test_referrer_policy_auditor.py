"""Tests for scripts/02_http_web/referrer_policy_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("referrer_policy_auditor", ROOT / "scripts/02_http_web/referrer_policy_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_referrer_policy_fallback_and_unsafe(tmp_path: Path) -> None:
    out1 = tmp_path / "ok.json"
    assert MOD.main(["--header", "unsafe-url, strict-origin-when-cross-origin", "--format", "json", "--output", str(out1), "--fail-on-findings"]) == 0
    assert json.loads(out1.read_text(encoding="utf-8"))["metadata"]["effective_policy"] == "strict-origin-when-cross-origin"

    out2 = tmp_path / "bad.json"
    assert MOD.main(["--header", "unsafe-url, bogus-token", "--format", "json", "--output", str(out2), "--fail-on-findings"]) == 1
    rules = {f["rule_id"] for f in json.loads(out2.read_text(encoding="utf-8"))["findings"]}
    assert "REFPOL-INVALID-TOKEN" in rules
    assert "REFPOL-UNSAFE-URL" in rules
