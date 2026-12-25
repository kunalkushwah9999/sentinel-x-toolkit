from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/04_api_openapi/har_sensitive_data_detector.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_pii_secrets_luhn_and_redacts_everything(tmp_path: Path) -> None:
    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123456"
    fake_aws = "AKIA1234567890ABCDEF"
    fake_card = "4532 0151 1283 0366"  # standard valid Luhn test number
    fake_ssn = "123-45-6789"
    fake_q = "QUERY_SECRET_TOKEN_99"
    har = {
        "log": {
            "entries": [
                {
                    "request": {
                        "url": f"https://api.example.test/v1/me?access_token={fake_q}",
                        "queryString": [{"name": "access_token", "value": fake_q}],
                    },
                    "response": {
                        "content": {
                            "text": (
                                f'{{"jwt":"{fake_jwt}","key":"{fake_aws}","card":"{fake_card}",'
                                f'"ssn":"{fake_ssn}","email":"alice@example.test",'
                                '"err":"Traceback (most recent call last):\\n  File a.py"}'
                            )
                        }
                    },
                }
            ]
        }
    }
    p = tmp_path / "traffic.har"
    p.write_text(json.dumps(har), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    for secret in (fake_jwt, fake_aws, fake_card, "4532015112830366", fake_ssn, fake_q, "alice@example.test"):
        assert secret not in res.stdout
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "HAR-DATA-QUERY-CREDENTIAL",
        "HAR-DATA-JWT",
        "HAR-DATA-AWS-KEY",
        "HAR-DATA-CARD-LUHN",
        "HAR-DATA-SSN-LIKE",
        "HAR-DATA-EMAIL",
        "HAR-DATA-STACKTRACE",
    } <= rules
