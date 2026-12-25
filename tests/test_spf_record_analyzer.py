"""Tests for scripts/01_passive_recon/spf_record_analyzer.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("spf_record_analyzer", ROOT / "scripts/01_passive_recon/spf_record_analyzer.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_spf_flags_plus_all_ptr_and_lookup_limit(tmp_path: Path) -> None:
    rec = "v=spf1 " + " ".join(f"include:s{i}.example.test" for i in range(11)) + " ptr +all"
    out = tmp_path / "spf.json"
    rc = MOD.main(["--record", rec, "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "SPF-PASS-ALL" in rules
    assert "SPF-DEPRECATED-PTR" in rules
    assert "SPF-LOOKUP-LIMIT-EXCEEDED" in rules


def test_spf_multiple_records(tmp_path: Path) -> None:
    out = tmp_path / "multi.json"
    rc = MOD.main(["--record", "v=spf1 -all", "--record", "v=spf1 ~all", "--format", "json", "--output", str(out)])
    assert rc == 0
    assert any(f["rule_id"] == "SPF-MULTIPLE-RECORDS" for f in json.loads(out.read_text(encoding="utf-8"))["findings"])
