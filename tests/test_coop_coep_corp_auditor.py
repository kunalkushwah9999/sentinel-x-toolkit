"""Tests for scripts/02_http_web/coop_coep_corp_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("coop_coep_corp_auditor", ROOT / "scripts/02_http_web/coop_coep_corp_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_cross_origin_isolation_states(tmp_path: Path) -> None:
    good = tmp_path / "good.json"
    good.write_text(
        json.dumps(
            {
                "Cross-Origin-Opener-Policy": "same-origin",
                "Cross-Origin-Embedder-Policy": "require-corp",
                "Cross-Origin-Resource-Policy": "same-origin",
            }
        ),
        encoding="utf-8",
    )
    out_ok = tmp_path / "ok.json"
    assert MOD.main(["--input", str(good), "--format", "json", "--output", str(out_ok), "--fail-on-findings"]) == 0
    assert json.loads(out_ok.read_text(encoding="utf-8"))["metadata"]["cross_origin_isolated"] is True

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"Cross-Origin-Opener-Policy": "unsafe-none", "Cross-Origin-Resource-Policy": "weird"}), encoding="utf-8")
    out_bad = tmp_path / "bad_out.json"
    assert MOD.main(["--input", str(bad), "--format", "json", "--output", str(out_bad), "--fail-on-findings"]) == 1
    rules = {f["rule_id"] for f in json.loads(out_bad.read_text(encoding="utf-8"))["findings"]}
    assert "COI-COOP-UNSAFE-NONE" in rules
    assert "COI-CORP-INVALID" in rules
