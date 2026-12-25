from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "api_error_leak_har_auditor.py"


def test_detects_error_leaks_without_echoing_body(tmp_path: Path) -> None:
    secret_body = "psycopg2.OperationalError SECRET_DB_MSG /var/www/app Traceback (most recent call last) Werkzeug Debugger"
    har = {
        "log": {
            "entries": [
                {
                    "request": {"url": "https://api.example.test/boom"},
                    "response": {"status": 500, "content": {"text": secret_body}},
                }
            ]
        }
    }
    p = tmp_path / "err.har"
    p.write_text(json.dumps(har), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    assert "SECRET_DB_MSG" not in proc.stdout
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {"ERR-SQL-LEAK", "ERR-STACKTRACE-LEAK", "ERR-INTERNAL-PATH-LEAK", "ERR-DEBUG-PAGE-LEAK"}.issubset(ids)
