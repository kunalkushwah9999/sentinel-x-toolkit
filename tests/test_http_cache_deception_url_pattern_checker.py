from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "http_cache_deception_url_pattern_checker.py"


def test_detects_auth_cache_hit_and_deceptive_path(tmp_path: Path) -> None:
    cookie_val = "SID_SECRET_CACHE_TEST"
    har = {
        "log": {
            "entries": [
                {
                    "request": {"url": "https://app.example.test/profile;x.css", "headers": [{"name": "Cookie", "value": f"sid={cookie_val}"}]},
                    "response": {"status": 200, "headers": [{"name": "X-Cache", "value": "HIT"}]},
                },
                {
                    "request": {"url": "https://app.example.test/account/fake.js", "headers": [{"name": "Authorization", "value": "Bearer SECRET_TOK"}]},
                    "response": {"status": 200, "headers": [{"name": "Cache-Control", "value": "public"}]},
                },
            ]
        }
    }
    p = tmp_path / "wcd.har"
    p.write_text(json.dumps(har), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    assert cookie_val not in proc.stdout and "SECRET_TOK" not in proc.stdout
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {"WCD-AUTH-CACHE-HIT", "WCD-DECEPTIVE-PATH-CACHEABLE"}.issubset(ids)
