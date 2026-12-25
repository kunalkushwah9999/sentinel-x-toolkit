"""Tests for scripts/12_mobile_security/mobile_source_security_scanner.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("mobile_source_security_scanner", ROOT / "scripts/12_mobile_security/mobile_source_security_scanner.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_mobile_source_scanner_android_and_ios(tmp_path: Path) -> None:
    kt = tmp_path / "Web.kt"
    kt.write_text(
        "\n".join(
            [
                "webView.settings.javaScriptEnabled = true",
                "webView.addJavascriptInterface(bridge, 'JS')",
                "handler.proceed()",
                'Cipher.getInstance("AES/ECB/PKCS5Padding")',
                'Log.d("AUTH", "token=" + token)',
            ]
        ),
        encoding="utf-8",
    )
    sw = tmp_path / "Store.swift"
    sw.write_text(
        "\n".join(
            [
                "let w = UIWebView()",
                'UserDefaults.standard.set(val, forKey: "access_token")',
                "let attr = kSecAttrAccessibleAlways",
                "CC_MD5(ptr, len, &digest)",
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "mob.json"
    rc = MOD.main(["--input", str(tmp_path), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    for expected in (
        "MOB-AND-WEBVIEW-JS",
        "MOB-AND-JS-BRIDGE",
        "MOB-AND-SSL-PROCEED",
        "MOB-AND-AES-ECB",
        "MOB-AND-LOG-SECRET",
        "MOB-IOS-UIWEBVIEW",
        "MOB-IOS-USERDEFAULTS-SECRET",
        "MOB-IOS-KEYCHAIN-ALWAYS",
        "MOB-IOS-WEAK-HASH",
    ):
        assert expected in rules
