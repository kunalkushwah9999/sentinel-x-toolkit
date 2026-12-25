"""Tests for scripts/02_http_web/csp_policy_analyzer.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("csp_policy_analyzer", ROOT / "scripts/02_http_web/csp_policy_analyzer.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_weak_csp_flags_risks(tmp_path: Path) -> None:
    out = tmp_path / "csp.json"
    rc = MOD.main(
        [
            "--policy",
            "script-src 'self' 'unsafe-inline' 'unsafe-eval' *; img-src http://cdn.example.test",
            "--report-only",
            "--format",
            "json",
            "--output",
            str(out),
            "--fail-on-findings",
        ]
    )
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "CSP-REPORT-ONLY" in rules
    assert "CSP-SCRIPT-UNSAFE-INLINE" in rules
    assert "CSP-SCRIPT-UNSAFE-EVAL" in rules
    assert "CSP-SCRIPT-BROAD-WILDCARD" in rules
    assert "CSP-OBJECT-SRC-PERMISSIVE" in rules
    assert "CSP-BASE-URI-MISSING" in rules
    assert "CSP-INSECURE-HTTP-SOURCE" in rules


def test_nonce_cancels_unsafe_inline_warning(tmp_path: Path) -> None:
    out = tmp_path / "csp_ok.json"
    rc = MOD.main(
        [
            "--policy",
            "default-src 'none'; script-src 'nonce-abc123' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            "--format",
            "json",
            "--output",
            str(out),
            "--fail-on-findings",
        ]
    )
    assert rc == 0
    assert json.loads(out.read_text(encoding="utf-8"))["findings"] == []


def test_empty_policy_error() -> None:
    assert MOD.main(["--policy", "   ;  "]) == 2
