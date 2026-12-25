from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "api_rate_limit_header_consistency_auditor.py"


def test_detects_missing_rl_headers_and_retry_after(tmp_path: Path) -> None:
    har = {
        "log": {
            "entries": [
                {"request": {"url": "https://api.example.test/login"}, "response": {"status": 200, "headers": []}},
                {"request": {"url": "https://api.example.test/otp"}, "response": {"status": 429, "headers": [{"name": "X-RateLimit-Limit", "value": "5"}]}},
            ]
        }
    }
    p = tmp_path / "rl.har"
    p.write_text(json.dumps(har), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {"RL-SENSITIVE-NO-HEADERS", "RL-429-MISSING-RETRY-AFTER"}.issubset(ids)
