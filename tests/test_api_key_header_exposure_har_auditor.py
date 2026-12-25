from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "api_key_header_exposure_har_auditor.py"


def test_detects_query_key_http_cache_and_cross_host_reuse_redacted(tmp_path: Path) -> None:
    raw_key = "SUPER_PRIVATE_API_KEY_55555"
    har = {
        "log": {
            "entries": [
                {
                    "request": {
                        "url": f"http://api.example.test/v1/data?api_key={raw_key}",
                        "headers": [{"name": "Authorization", "value": f"Bearer {raw_key}"}],
                    },
                    "response": {"headers": [{"name": "Cache-Control", "value": "public"}]},
                },
                {
                    "request": {
                        "url": "https://other.example.test/webhook",
                        "headers": [{"name": "Authorization", "value": f"Bearer {raw_key}"}],
                    },
                    "response": {"headers": [{"name": "Cache-Control", "value": "no-store"}]},
                },
            ]
        }
    }
    p = tmp_path / "sess.har"
    p.write_text(json.dumps(har), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    assert raw_key not in proc.stdout
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "CRED-QUERY-PARAM-TRANSPORT",
        "CRED-PLAINTEXT-HTTP",
        "CRED-RESP-MISSING-NO-STORE",
        "CRED-CROSS-HOST-REUSE",
    }.issubset(ids)
