from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/02_http_web/header_drift_comparator.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_regressions_and_redacts_cookies(tmp_path: Path) -> None:
    base = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        "Set-Cookie": "sid=BASECOOKIE99; Secure; HttpOnly; SameSite=Strict",
    }
    curr = {
        "Strict-Transport-Security": "max-age=3600",
        "Content-Security-Policy": "default-src 'self' 'unsafe-inline'",
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Credentials": "true",
        "Cache-Control": "public, max-age=60",
        "Set-Cookie": "sid=PRODCOOKIE88; SameSite=None",
        "X-Debug-Token": "DBGSECRET77",
    }
    bp, cp = tmp_path / "base.json", tmp_path / "curr.json"
    bp.write_text(json.dumps(base), encoding="utf-8")
    cp.write_text(json.dumps(curr), encoding="utf-8")

    res = _run("--baseline", str(bp), "--current", str(cp), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    for secret in ("BASECOOKIE99", "PRODCOOKIE88", "DBGSECRET77"):
        assert secret not in res.stdout
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "HDR-DRIFT-MISSING",
        "HDR-DRIFT-HSTS-WEAKENED",
        "HDR-DRIFT-HSTS-SUBDOMAINS-DROPPED",
        "HDR-DRIFT-CSP-WEAKENED",
        "HDR-DRIFT-CORS-WILDCARD",
        "HDR-DRIFT-CORS-CREDENTIALS-ENABLED",
        "HDR-DRIFT-CACHE-NOSTORE-REMOVED",
        "HDR-DRIFT-COOKIE-FLAG-DROPPED",
        "HDR-DRIFT-BANNER-ADDED",
    } <= rules
