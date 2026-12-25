"""Tests for scripts/12_mobile_security/android_assetlinks_json_validator.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("android_assetlinks_json_validator", ROOT / "scripts/12_mobile_security/android_assetlinks_json_validator.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_assetlinks_valid_and_invalid(tmp_path: Path) -> None:
    good_fp = ":".join(["AA"] * 32)
    f = tmp_path / "assetlinks.json"
    f.write_text(
        json.dumps(
            [
                {
                    "relation": ["delegate_permission/common.handle_all_urls"],
                    "target": {"namespace": "android_app", "package_name": "com.demo.app", "sha256_cert_fingerprints": [good_fp]},
                },
                {
                    "relation": ["delegate_permission/common.handle_all_urls"],
                    "target": {"namespace": "android_app", "package_name": "badpkg", "sha256_cert_fingerprints": ["BAD:FP"]},
                },
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "al.json"
    assert MOD.main(["--input", str(f), "--format", "json", "--output", str(out), "--fail-on-findings"]) == 1
    rules = {x["rule_id"] for x in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "ASSETLINKS-INVALID-PACKAGE" in rules
    assert "ASSETLINKS-BAD-FINGERPRINT" in rules
    assert MOD.main(["--url", "https://app.example.test/.well-known/assetlinks.json"]) == 3
