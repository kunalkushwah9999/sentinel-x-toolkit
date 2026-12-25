"""Tests for scripts/12_mobile_security/android_gradle_security_linter.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("android_gradle_security_linter", ROOT / "scripts/12_mobile_security/android_gradle_security_linter.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_gradle_linter_redacts_passwords_and_flags_risks(tmp_path: Path) -> None:
    pwd = "HardcodedKeystorePass99"
    gf = tmp_path / "build.gradle.kts"
    gf.write_text(
        f"""
repositories {{
    maven {{ url = uri("http://insecure.maven.test/repo"); allowInsecureProtocol = true }}
}}
android {{
    signingConfigs {{
        create("release") {{
            storePassword = "{pwd}"
        }}
    }}
    buildTypes {{
        release {{
            isMinifyEnabled = false
            isDebuggable = true
        }}
    }}
}}
dependencies {{
    implementation("com.example:lib:1.+")
}}
""",
        encoding="utf-8",
    )
    out = tmp_path / "g.json"
    assert MOD.main(["--input", str(gf), "--format", "json", "--output", str(out), "--fail-on-findings"]) == 1
    raw = out.read_text(encoding="utf-8")
    assert pwd not in raw
    rules = {f["rule_id"] for f in json.loads(raw)["findings"]}
    assert "GRADLE-HTTP-MAVEN-REPO" in rules
    assert "GRADLE-INSECURE-PROTOCOL-ALLOWED" in rules
    assert "GRADLE-HARDCODED-SIGNING-PWD" in rules
    assert "GRADLE-RELEASE-NO-MINIFY" in rules
    assert "GRADLE-RELEASE-DEBUGGABLE" in rules
    assert "GRADLE-DYNAMIC-DEP-VERSION" in rules
