"""Tests for scripts/12_mobile_security/ios_entitlements_auditor.py."""

from __future__ import annotations

import importlib.util
import json
import plistlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("ios_entitlements_auditor", ROOT / "scripts/12_mobile_security/ios_entitlements_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_entitlements_flags_debug_and_relaxations(tmp_path: Path) -> None:
    ent = {
        "get-task-allow": True,
        "aps-environment": "development",
        "com.apple.security.cs.disable-library-validation": True,
        "keychain-access-groups": ["TEAMID.*"],
        "com.apple.developer.associated-domains": ["applinks:*.example.test"],
    }
    efile = tmp_path / "app.entitlements"
    efile.write_bytes(plistlib.dumps(ent, fmt=plistlib.FMT_XML))
    out = tmp_path / "ent.json"
    rc = MOD.main(["--input", str(efile), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "IOS-ENT-GET-TASK-ALLOW" in rules
    assert "IOS-ENT-APS-DEV" in rules
    assert "IOS-ENT-RELAXED-CODESIGN" in rules
    assert "IOS-ENT-KEYCHAIN-WILDCARD" in rules
    assert "IOS-ENT-ASSOC-WILDCARD" in rules
