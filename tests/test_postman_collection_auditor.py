from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/04_api_openapi/postman_collection_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_literals_and_redacts_secrets_while_allowing_vars(tmp_path: Path) -> None:
    collection = {
        "item": [
            {
                "name": "Folder",
                "item": [
                    {
                        "name": "Unsafe",
                        "protocolProfileBehavior": {"strictSSL": False},
                        "request": {
                            "url": {
                                "raw": "http://api.example.test/v1/data?api_key=RAWQUERYKEY9",
                                "query": [{"key": "api_key", "value": "RAWQUERYKEY9"}],
                            },
                            "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "RAWBEARERTOKEN8"}]},
                            "header": [{"key": "Authorization", "value": "Bearer RAWHEADERTOK7"}],
                        },
                    },
                    {
                        "name": "Safe",
                        "request": {
                            "url": {
                                "raw": "https://api.example.test/v1/data?api_key={{api_key}}",
                                "query": [{"key": "api_key", "value": "{{api_key}}"}],
                            },
                            "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{jwt}}"}]},
                            "header": [{"key": "Authorization", "value": "Bearer {{jwt}}"}],
                        },
                    },
                ],
            }
        ]
    }
    p = tmp_path / "col.json"
    p.write_text(json.dumps(collection), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    for secret in ("RAWQUERYKEY9", "RAWBEARERTOKEN8", "RAWHEADERTOK7"):
        assert secret not in res.stdout
    data = json.loads(res.stdout)
    assert data["metadata"]["requests_audited"] == 2
    rules = {f["rule_id"] for f in data["findings"]}
    assert rules == {"POSTMAN-HTTP-URL", "POSTMAN-LITERAL-QUERY-SECRET", "POSTMAN-HARDCODED-AUTH", "POSTMAN-HARDCODED-HEADER", "POSTMAN-STRICT-SSL-OFF"}
    assert not any("Safe" in f["target"] for f in data["findings"])
