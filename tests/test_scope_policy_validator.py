"""Tests for scripts/11_utilities/scope_policy_validator.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("scope_policy_validator", ROOT / "scripts/11_utilities/scope_policy_validator.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_valid_policy_and_url_checks(tmp_path: Path) -> None:
    example = ROOT / "examples/scope.example.json"
    out = tmp_path / "ok.json"
    rc = MOD.main(
        [
            "--scope",
            str(example),
            "--check-url",
            "https://app.example.test/api/v1/health",
            "--check-category",
            "http_headers",
            "--format",
            "json",
            "--output",
            str(out),
        ]
    )
    assert rc == 0
    assert json.loads(out.read_text(encoding="utf-8"))["checks"][0]["allowed"] is True


def test_denied_url_exits_3(tmp_path: Path) -> None:
    example = ROOT / "examples/scope.example.json"
    out = tmp_path / "deny.json"
    rc = MOD.main(
        [
            "--scope",
            str(example),
            "--check-url",
            "https://payments.staging.example.test/pay",
            "--format",
            "json",
            "--output",
            str(out),
        ]
    )
    assert rc == 3
    assert json.loads(out.read_text(encoding="utf-8"))["checks"][0]["allowed"] is False


def test_invalid_policy_exits_2(tmp_path: Path) -> None:
    bad = tmp_path / "bad_scope.json"
    bad.write_text('{"approved_ports": ["not_an_int"]}', encoding="utf-8")
    assert MOD.main(["--scope", str(bad)]) == 2
