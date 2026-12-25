"""Tests for scripts/12_mobile_security/android_network_sec_config_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from datetime import date
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("android_network_sec_config_auditor", ROOT / "scripts/12_mobile_security/android_network_sec_config_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_nsc_flags_user_ca_cleartext_and_pin_issues() -> None:
    pytest.importorskip("defusedxml")
    xml = """<?xml version="1.0"?>
    <network-security-config>
      <base-config cleartextTrafficPermitted="true">
        <trust-anchors>
          <certificates src="user" overridePins="true"/>
        </trust-anchors>
      </base-config>
      <domain-config>
        <domain includeSubdomains="true">api.example.test</domain>
        <pin-set expiration="2025-01-01">
          <pin digest="SHA-1">abc=</pin>
        </pin-set>
      </domain-config>
      <debug-overrides>
        <trust-anchors><certificates src="user"/></trust-anchors>
      </debug-overrides>
    </network-security-config>"""
    rep = MOD.audit_nsc(xml, "nsc.xml", today=date(2026, 12, 25))
    rules = {f.rule_id for f in rep.findings}
    assert "ANDROID-NSC-CLEARTEXT" in rules
    assert "ANDROID-NSC-USER-CA-PROD" in rules
    assert "ANDROID-NSC-OVERRIDE-PINS" in rules
    assert "ANDROID-NSC-NO-BACKUP-PIN" in rules
    assert "ANDROID-NSC-WEAK-PIN-DIGEST" in rules
    assert "ANDROID-NSC-EXPIRED-PINSET" in rules
    # Only 1 USER-CA-PROD (base-config, NOT debug-overrides!)
    assert sum(1 for f in rep.findings if f.rule_id == "ANDROID-NSC-USER-CA-PROD") == 1
