from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/06_js_frontend/html_meta_security_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_meta_csp_refresh_set_cookie_referrer_and_missing_charset(tmp_path: Path) -> None:
    html = (
        "<html><head>"
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'self' 'unsafe-inline'; frame-ancestors 'none'\">"
        "<meta http-equiv='Refresh' content='0;url=http://other.test/next'>"
        "<meta http-equiv='Set-Cookie' content='a=b'>"
        "<meta name='referrer' content='unsafe-url'>"
        "</head><body></body></html>"
    )
    p = tmp_path / "page.html"
    p.write_text(html, encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "META-CSP-UNSAFE-TOKEN",
        "META-CSP-IGNORED-DIRECTIVE",
        "META-REFRESH-HTTP",
        "META-SET-COOKIE",
        "META-REFERRER-PERMISSIVE",
        "META-MISSING-CHARSET",
    } <= rules
