"""Tests for scripts/03_network_tls/cipher_suite_policy_checker.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("cipher_suite_policy_checker", ROOT / "scripts/03_network_tls/cipher_suite_policy_checker.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_cipher_grading(tmp_path: Path) -> None:
    out = tmp_path / "ciphers.json"
    rc = MOD.main(
        [
            "--ciphers",
            "TLS_AES_256_GCM_SHA384:ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA:DES-CBC3-SHA:NULL-MD5:AES256-GCM-SHA384",
            "--format",
            "json",
            "--output",
            str(out),
            "--fail-on-findings",
        ]
    )
    assert rc == 1
    grades = json.loads(out.read_text(encoding="utf-8"))["metadata"]["grades"]
    assert grades["TLS_AES_256_GCM_SHA384"] == "strong"
    assert grades["ECDHE-RSA-AES128-GCM-SHA256"] == "strong"
    assert grades["RC4-SHA"] == "high"
    assert grades["DES-CBC3-SHA"] == "high"
    assert grades["NULL-MD5"] == "critical"
    assert grades["AES256-GCM-SHA384"] == "weak"
