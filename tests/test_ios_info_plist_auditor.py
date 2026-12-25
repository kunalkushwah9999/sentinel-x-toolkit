"""Tests for scripts/12_mobile_security/ios_info_plist_auditor.py."""

from __future__ import annotations

import importlib.util
import json
import plistlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("ios_info_plist_auditor", ROOT / "scripts/12_mobile_security/ios_info_plist_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_info_plist_binary_and_redaction(tmp_path: Path) -> None:
    secret_val = "iOSPlistSecretDoNotEmit99"
    pl = {
        "CFBundleIdentifier": "com.demo.ios",
        "NSAppTransportSecurity": {
            "NSAllowsArbitraryLoads": True,
            "NSAllowsArbitraryLoadsInWebContent": True,
            "NSExceptionDomains": {
                "legacy.example.test": {
                    "NSExceptionAllowsInsecureHTTPLoads": True,
                    "NSExceptionMinimumTLSVersion": "TLSv1.0",
                    "NSExceptionRequiresForwardSecrecy": False,
                }
            },
        },
        "UIFileSharingEnabled": True,
        "LSSupportsOpeningDocumentsInPlace": True,
        "CFBundleURLTypes": [{"CFBundleURLSchemes": ["demoapp"]}],
        "API_SECRET": secret_val,
    }
    pfile = tmp_path / "Info.plist"
    pfile.write_bytes(plistlib.dumps(pl, fmt=plistlib.FMT_BINARY))
    out = tmp_path / "ios.json"
    rc = MOD.main(["--input", str(pfile), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    raw = out.read_text(encoding="utf-8")
    assert secret_val not in raw
    rules = {f["rule_id"] for f in json.loads(raw)["findings"]}
    for expected in (
        "IOS-ATS-ARBITRARY-LOADS",
        "IOS-ATS-WEBCONTENT-HTTP",
        "IOS-ATS-DOMAIN-HTTP",
        "IOS-ATS-WEAK-TLS",
        "IOS-ATS-NO-PFS",
        "IOS-FILE-SHARING-ENABLED",
        "IOS-DOCS-OPEN-IN-PLACE",
        "IOS-CUSTOM-URL-SCHEMES",
        "IOS-PLIST-SECRET-KEY",
    ):
        assert expected in rules
