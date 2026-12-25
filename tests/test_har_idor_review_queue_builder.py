from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "har_idor_review_queue_builder.py"


def test_builds_redacted_bola_review_queue(tmp_path: Path) -> None:
    secret_email = "victim.private@company.test"
    har = {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "https://api.example.test/v1/users/42/invoices?org_id=9",
                        "headers": [{"name": "Authorization", "value": "Bearer SECRET_BEARER"}],
                    },
                    "response": {
                        "status": 200,
                        "content": {"text": json.dumps({"email": secret_email, "balance": 1200})},
                    },
                }
            ]
        }
    }
    p = tmp_path / "sess.har"
    p.write_text(json.dumps(har), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    assert secret_email not in proc.stdout and "SECRET_BEARER" not in proc.stdout
    findings = json.loads(proc.stdout)["findings"]
    assert len(findings) == 1
    assert findings[0]["status"] == "potential"
    assert findings[0]["target"] == "api.example.test/v1/users/{id}/invoices"
    assert sorted(findings[0]["evidence"]["sensitive_field_names"]) == ["balance", "email"]
