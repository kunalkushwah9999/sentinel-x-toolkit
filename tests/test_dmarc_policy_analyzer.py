"""Tests for scripts/01_passive_recon/dmarc_policy_analyzer.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("dmarc_policy_analyzer", ROOT / "scripts/01_passive_recon/dmarc_policy_analyzer.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_dmarc_weak_policy_and_bad_rua(tmp_path: Path) -> None:
    out = tmp_path / "dmarc.json"
    rc = MOD.main(
        [
            "--record",
            "v=DMARC1; p=reject; sp=none; pct=50; rua=https://bad.example.test; adkim=x",
            "--format",
            "json",
            "--output",
            str(out),
            "--fail-on-findings",
        ]
    )
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "DMARC-WEAK-SUBDOMAIN-POLICY" in rules
    assert "DMARC-PARTIAL-ENFORCEMENT" in rules
    assert "DMARC-BAD-RUA-SCHEME" in rules
    assert "DMARC-INVALID-ALIGNMENT" in rules


def test_dmarc_invalid_version() -> None:
    assert MOD.main(["--record", "p=reject"]) == 2
