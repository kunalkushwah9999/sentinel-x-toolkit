"""Tests for scripts/12_mobile_security/mobile_deeplink_inventory_auditor.py."""

from __future__ import annotations

import importlib.util
import json
import plistlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("mobile_deeplink_inventory_auditor", ROOT / "scripts/12_mobile_security/mobile_deeplink_inventory_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_cross_platform_deeplink_audit(tmp_path: Path) -> None:
    pytest.importorskip("defusedxml")
    mf = tmp_path / "AndroidManifest.xml"
    mf.write_text(
        """<?xml version="1.0"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.app">
          <application>
            <activity android:name=".LinkActivity">
              <intent-filter>
                <category android:name="android.intent.category.BROWSABLE"/>
                <data android:scheme="https" android:host="app.example.test" android:pathPrefix="/"/>
                <data android:scheme="http" android:host="legacy.example.test"/>
                <data android:scheme="demoapp" android:host="open"/>
              </intent-filter>
            </activity>
          </application>
        </manifest>""",
        encoding="utf-8",
    )
    pl = tmp_path / "Info.plist"
    pl.write_bytes(plistlib.dumps({"CFBundleURLTypes": [{"CFBundleURLSchemes": ["demoios"]}]}))
    ent = tmp_path / "app.entitlements"
    ent.write_bytes(plistlib.dumps({"com.apple.developer.associated-domains": ["applinks:*.example.test"]}))

    out = tmp_path / "links.json"
    rc = MOD.main(
        ["--android", str(mf), "--ios-plist", str(pl), "--ios-entitlements", str(ent), "--format", "json", "--output", str(out), "--fail-on-findings"]
    )
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "DEEPLINK-ANDROID-UNVERIFIED-HTTPS" in rules
    assert "DEEPLINK-ANDROID-HTTP" in rules
    assert "DEEPLINK-ANDROID-CUSTOM-SCHEME" in rules
    assert "DEEPLINK-ANDROID-ROOT-PREFIX" in rules
    assert "DEEPLINK-IOS-CUSTOM-SCHEME" in rules
    assert "DEEPLINK-IOS-ASSOC-WILDCARD" in rules
