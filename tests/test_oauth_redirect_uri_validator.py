"""Tests for scripts/05_auth_session/oauth_redirect_uri_validator.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("oauth_redirect_uri_validator", ROOT / "scripts/05_auth_session/oauth_redirect_uri_validator.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_redirect_uri_web_and_mobile_checks(tmp_path: Path) -> None:
    inp = tmp_path / "uris.txt"
    inp.write_text(
        "\n".join(
            [
                "https://app.example.test/callback",
                "http://127.0.0.1:8080/cb",
                "https://*.example.test/cb",
                "http://app.example.test/cb#frag",
                "https://user@app.example.test/cb?next=https://x",
                "javascript:alert(1)",
                "myapp://oauth",
                "com.demo.app:/oauth2redirect",
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "red.json"
    rc = MOD.main(["--input", str(inp), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    for expected in (
        "REDIRECT-WILDCARD",
        "REDIRECT-HTTP-NON-LOOPBACK",
        "REDIRECT-FRAGMENT",
        "REDIRECT-USERINFO",
        "REDIRECT-NESTED-PARAM",
        "REDIRECT-DANGEROUS-SCHEME",
        "REDIRECT-MOBILE-WEAK-CUSTOM-SCHEME",
        "REDIRECT-MOBILE-CUSTOM-SCHEME",
    ):
        assert expected in rules
