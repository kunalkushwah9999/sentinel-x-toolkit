"""Tests for scripts/02_http_web/permissions_policy_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("permissions_policy_auditor", ROOT / "scripts/02_http_web/permissions_policy_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_permissions_policy_wildcards_and_http(tmp_path: Path) -> None:
    out = tmp_path / "pp.json"
    rc = MOD.main(
        [
            "--header",
            'camera=*, geolocation=("http://insecure.example.test"), microphone=()',
            "--format",
            "json",
            "--output",
            str(out),
            "--fail-on-findings",
        ]
    )
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "PERMPOL-WILDCARD-ALLOW" in rules
    assert "PERMPOL-HTTP-ORIGIN" in rules
