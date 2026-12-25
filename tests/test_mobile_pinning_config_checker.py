"""Tests for scripts/12_mobile_security/mobile_pinning_config_checker.py."""

from __future__ import annotations

import importlib.util
import json
import plistlib
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("mobile_pinning_config_checker", ROOT / "scripts/12_mobile_security/mobile_pinning_config_checker.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_trustkit_and_okhttp_pinning_checks(tmp_path: Path) -> None:
    tk = {
        "TSKConfiguration": {
            "TSKPinnedDomains": {
                "api.example.test": {
                    "TSKEnforcePinning": False,
                    "TSKExpirationDate": "2024-01-01",
                    "TSKPublicKeyHashes": ["onlyone="],
                }
            }
        }
    }
    rep = MOD.audit_trustkit_dict(tk, "TrustKit.plist", today=date(2026, 12, 25))
    rules = {f.rule_id for f in rep.findings}
    assert "PIN-TRUSTKIT-REPORT-ONLY" in rules
    assert "PIN-TRUSTKIT-NO-BACKUP" in rules
    assert "PIN-TRUSTKIT-EXPIRED" in rules

    src = tmp_path / "Net.kt"
    src.write_text('pinner.add("api.example.test", "sha1/abc")\nval e = DisabledTrustEvaluator()\n', encoding="utf-8")
    out = tmp_path / "pin.json"
    assert MOD.main(["--input", str(src), "--format", "json", "--output", str(out), "--fail-on-findings"]) == 1
    srules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "PIN-OKHTTP-WEAK-SHA1" in srules
    assert "PIN-OKHTTP-NO-BACKUP" in srules
    assert "PIN-ALAMOFIRE-DISABLED-TRUST" in srules
