"""Tests for scripts/11_utilities/url_canonicalizer.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("url_canonicalizer", ROOT / "scripts/11_utilities/url_canonicalizer.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_url_canonicalization_and_hygiene_flags(tmp_path: Path) -> None:
    out = tmp_path / "urls.json"
    rc = MOD.main(
        [
            "--url",
            "HTTPS://App.Example.Test:443/a/b/../c/?utm_source=x&z=2&a=1#frag",
            "--url",
            "https://app.example.test/a/c/?a=1&z=2",
            "--url",
            "http://user@xn--pple-43d.example.test/x\\y/%252e%252e/z",
            "--strip-tracking",
            "--format",
            "json",
            "--output",
            str(out),
            "--fail-on-findings",
        ]
    )
    assert rc == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["metadata"]["duplicates_detected"] == 1
    assert data["metadata"]["urls"][0]["canonical"] == "https://app.example.test/a/c/?a=1&z=2"
    rules = {f["rule_id"] for f in data["findings"]}
    assert "URL-FLAG-USERINFO_PRESENT" in rules
    assert "URL-FLAG-IDN_OR_PUNYCODE" in rules
    assert "URL-FLAG-BACKSLASH_PRESENT" in rules
    assert "URL-FLAG-DOUBLE_ENCODED_META" in rules
    assert "URL-FLAG-PLAINTEXT_SCHEME" in rules
