"""Tests for scripts/12_mobile_security/android_manifest_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("android_manifest_auditor", ROOT / "scripts/12_mobile_security/android_manifest_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_android_manifest_flags_risks_and_blocks_xxe(tmp_path: Path) -> None:
    pytest.importorskip("defusedxml")
    mf = tmp_path / "AndroidManifest.xml"
    mf.write_text(
        """<?xml version="1.0" encoding="utf-8"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.app">
          <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="30"/>
          <uses-permission android:name="android.permission.READ_SMS"/>
          <application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true" android:testOnly="true">
            <activity android:name=".MainActivity">
              <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
              </intent-filter>
            </activity>
            <service android:name=".SyncService" android:exported="true"/>
            <provider android:name=".DocProvider" android:exported="true" android:grantUriPermissions="true"/>
          </application>
        </manifest>""",
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    rc = MOD.main(["--input", str(mf), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    for expected in (
        "ANDROID-LOW-TARGET-SDK",
        "ANDROID-LOW-MIN-SDK",
        "ANDROID-SENSITIVE-PERMISSIONS",
        "ANDROID-DEBUGGABLE-TRUE",
        "ANDROID-TEST-ONLY",
        "ANDROID-ALLOW-BACKUP",
        "ANDROID-CLEARTEXT-TRAFFIC",
        "ANDROID-NO-NETWORK-SEC-CONFIG",
        "ANDROID-EXPORTED-NO-PERM",
        "ANDROID-PROVIDER-GRANT-URI",
    ):
        assert expected in rules

    evil = tmp_path / "xxe.xml"
    evil.write_text('<!DOCTYPE m [<!ENTITY x "1">]><manifest package="&x;"/>', encoding="utf-8")
    assert MOD.main(["--input", str(evil)]) == 2
