"""Tests for scripts/02_http_web/security_headers_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("security_headers_auditor", ROOT / "scripts/02_http_web/security_headers_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_weak_headers_json_report(tmp_path: Path) -> None:
    hdrs = tmp_path / "headers.json"
    hdrs.write_text(
        json.dumps(
            {
                "url": "https://app.example.test/",
                "headers": {
                    "Content-Type": "text/html",
                    "Server": "Apache/2.4.52",
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                },
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    rc = MOD.main(["--input", str(hdrs), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    rules = {f["rule_id"] for f in data["findings"]}
    assert "HDR-HSTS-MISSING" in rules
    assert "HDR-CSP-MISSING" in rules
    assert "HDR-FRAME-DEFENSE-MISSING" in rules
    assert "HDR-CORS-WILDCARD" in rules
    assert "HDR-TECH-DISCLOSURE" in rules


def test_hardened_headers_pass(tmp_path: Path) -> None:
    hdrs = tmp_path / "good.txt"
    hdrs.write_text(
        "\n".join(
            [
                "HTTP/1.1 200 OK",
                "Content-Type: text/html",
                "Strict-Transport-Security: max-age=31536000; includeSubDomains",
                "X-Content-Type-Options: nosniff",
                "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'",
                "Referrer-Policy: no-referrer",
                "Permissions-Policy: camera=()",
                "Cross-Origin-Opener-Policy: same-origin",
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    rc = MOD.main(["--input", str(hdrs), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 0
    assert json.loads(out.read_text(encoding="utf-8"))["findings"] == []


def test_active_url_requires_scope_and_confirm() -> None:
    assert MOD.main(["--url", "https://app.example.test/"]) == 3
