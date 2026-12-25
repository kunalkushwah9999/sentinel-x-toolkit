from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/09_validation_evidence/http_capture_normalizer.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_redacts_headers_cookies_query_and_json_body_secrets(tmp_path: Path) -> None:
    req = tmp_path / "req.txt"
    req.write_text(
        "POST /api/login?api_key=RAWQKEY99 HTTP/1.1\n"
        "Host: app.example.test\n"
        "Authorization: Bearer RAWBEARER88\n"
        "Cookie: sid=RAWCOOKIE77\n"
        "Content-Type: application/json\n\n"
        '{"user":"demo","password":"RAWPASSWORD66"}',
        encoding="utf-8",
    )
    resp = tmp_path / "resp.txt"
    resp.write_text(
        "HTTP/1.1 200 OK\n"
        "Set-Cookie: sid=RESPCOOKIE55; Secure; HttpOnly; SameSite=Strict\n"
        "Content-Type: application/json\n\n"
        '{"access_token":"RAWTOKEN44","ok":true}',
        encoding="utf-8",
    )
    res = _run("--request", str(req), "--response", str(resp), "--format", "json")
    assert res.returncode == 0
    for secret in ("RAWQKEY99", "RAWBEARER88", "RAWCOOKIE77", "RAWPASSWORD66", "RESPCOOKIE55", "RAWTOKEN44"):
        assert secret not in res.stdout
    data = json.loads(res.stdout)
    assert data["metadata"]["redactions_applied"] == 6
    assert "Secure; HttpOnly; SameSite" in data["metadata"]["response"]["headers"]["Set-Cookie"]
