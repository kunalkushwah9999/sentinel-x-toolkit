from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "http_security_txt_and_headers_matrix.py"


def test_detects_missing_core_headers_version_leak_and_drift(tmp_path: Path) -> None:
    data = {
        "https://app.example.test": {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
        },
        "https://api.example.test": {
            "Server": "nginx/1.24.0",
        },
    }
    p = tmp_path / "headers.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "HDR-MATRIX-MISSING-CORE",
        "HDR-MATRIX-VERSION-LEAK",
        "HDR-MATRIX-CROSS-HOST-DRIFT",
    }.issubset(ids)
