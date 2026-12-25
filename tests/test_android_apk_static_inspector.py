"""Tests for scripts/12_mobile_security/android_apk_static_inspector.py."""

from __future__ import annotations

import importlib.util
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("android_apk_static_inspector", ROOT / "scripts/12_mobile_security/android_apk_static_inspector.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_apk_inspector_redacts_secrets_and_flags_bundled_files(tmp_path: Path) -> None:
    fake_aws = "AKIA" + "9876ZYXW5432ABCD"
    apk = tmp_path / "demo.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"AXML")
        zf.writestr("classes.dex", b"DEX")
        zf.writestr("lib/arm64-v8a/libnative.so", b"ELF")
        zf.writestr("META-INF/CERT.RSA", b"SIG")
        zf.writestr("assets/.env", f"AWS={fake_aws}\n".encode("utf-8"))
        zf.writestr("assets/release.jks", b"KEYSTORE")
        zf.writestr("../bad.txt", b"zipslip")

    out = tmp_path / "apk.json"
    rc = MOD.main(["--input", str(apk), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    raw = out.read_text(encoding="utf-8")
    assert fake_aws not in raw
    data = json.loads(raw)
    assert data["metadata"]["dex_count"] == 1
    assert data["metadata"]["abis"] == ["arm64-v8a"]
    rules = {f["rule_id"] for f in data["findings"]}
    assert "APK-ZIPSLIP-PATH" in rules
    assert "APK-BUNDLED-SENSITIVE-FILE" in rules
    assert "APK-ASSET-SECRET-AWS_ACCESS_KEY" in rules
