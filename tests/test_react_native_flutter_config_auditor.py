"""Tests for scripts/12_mobile_security/react_native_flutter_config_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("react_native_flutter_config_auditor", ROOT / "scripts/12_mobile_security/react_native_flutter_config_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_expo_and_flutter_configs(tmp_path: Path) -> None:
    secret_val = "ExpoExtraSecretDoNotLeak"
    app = tmp_path / "app.json"
    app.write_text(
        json.dumps(
            {
                "expo": {
                    "scheme": "myexpo",
                    "ios": {"infoPlist": {"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}},
                    "android": {"usesCleartextTraffic": True, "allowBackup": True, "permissions": ["android.permission.READ_SMS"]},
                    "extra": {"API_SECRET": secret_val},
                }
            }
        ),
        encoding="utf-8",
    )
    out1 = tmp_path / "rn.json"
    assert MOD.main(["--input", str(app), "--format", "json", "--output", str(out1), "--fail-on-findings"]) == 1
    raw1 = out1.read_text(encoding="utf-8")
    assert secret_val not in raw1
    rules1 = {f["rule_id"] for f in json.loads(raw1)["findings"]}
    assert "RN-IOS-ATS-DISABLED" in rules1
    assert "RN-ANDROID-CLEARTEXT" in rules1
    assert "RN-EXTRA-SECRET-KEY" in rules1
    assert "RN-CUSTOM-SCHEME" in rules1

    pytest.importorskip("yaml")
    pub = tmp_path / "pubspec.yaml"
    pub.write_text("dependencies:\n  http: any\n  custom:\n    git:\n      url: http://example.test/p.git\n", encoding="utf-8")
    out2 = tmp_path / "fl.json"
    assert MOD.main(["--input", str(pub), "--format", "json", "--output", str(out2), "--fail-on-findings"]) == 1
    rules2 = {f["rule_id"] for f in json.loads(out2.read_text(encoding="utf-8"))["findings"]}
    assert "FLUTTER-UNPINNED-DEP" in rules2
    assert "FLUTTER-HTTP-GIT-DEP" in rules2
    assert "FLUTTER-UNPINNED-GIT-DEP" in rules2
