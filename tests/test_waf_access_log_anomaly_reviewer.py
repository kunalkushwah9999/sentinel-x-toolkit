from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "waf_access_log_anomaly_reviewer.py"


def test_detects_auth_burst_5xx_sensitive_path_and_hashes_ip(tmp_path: Path) -> None:
    lines = [
        '203.0.113.42 - - [25/Dec/2026:10:00:00 +0000] "POST /login HTTP/1.1" 401 123',
        '203.0.113.42 - - [25/Dec/2026:10:00:01 +0000] "POST /login HTTP/1.1" 401 123',
        '203.0.113.99 - - [25/Dec/2026:10:00:02 +0000] "GET /.env HTTP/1.1" 404 100',
        '203.0.113.99 - - [25/Dec/2026:10:00:03 +0000] "TRACE / HTTP/1.1" 405 10',
        '203.0.113.99 - - [25/Dec/2026:10:00:04 +0000] "GET /boom HTTP/1.1" 500 50',
    ]
    p = tmp_path / "access.log"
    p.write_text("\n".join(lines), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--auth-threshold", "2", "--err5xx-threshold", "1", "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    assert "203.0.113.42" not in proc.stdout and "203.0.113.99" not in proc.stdout
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {"LOG-AUTH-FAIL-BURST", "LOG-5XX-SPIKE", "LOG-SENSITIVE-PATH-PROBE", "LOG-UNUSUAL-HTTP-METHOD"}.issubset(ids)
