"""Tests for scripts/12_mobile_security/android_proguard_rules_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("android_proguard_rules_auditor", ROOT / "scripts/12_mobile_security/android_proguard_rules_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_proguard_flags_risky_rules(tmp_path: Path) -> None:
    pf = tmp_path / "proguard-rules.pro"
    pf.write_text("-dontobfuscate\n-dontshrink\n-ignorewarnings\n-keep class ** { *; }\n", encoding="utf-8")
    out = tmp_path / "pg.json"
    assert MOD.main(["--input", str(pf), "--format", "json", "--output", str(out), "--fail-on-findings"]) == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "PROGUARD-DONTOBFUSCATE" in rules
    assert "PROGUARD-DONTSHRINK" in rules
    assert "PROGUARD-IGNOREWARNINGS" in rules
    assert "PROGUARD-BROAD-KEEP" in rules
    assert "PROGUARD-NO-LOG-STRIPPING" in rules
