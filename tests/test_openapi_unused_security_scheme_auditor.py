from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "openapi_unused_security_scheme_auditor.py"


def test_detects_query_apikey_http_oauth_unused_and_undefined(tmp_path: Path) -> None:
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Test", "version": "1.0.0"},
        "components": {
            "securitySchemes": {
                "QueryKey": {"type": "apiKey", "in": "query", "name": "api_key"},
                "LegacyOAuth": {
                    "type": "oauth2",
                    "flows": {"implicit": {"authorizationUrl": "http://auth.example.test/authorize", "scopes": {}}},
                },
                "BearerNoFmt": {"type": "http", "scheme": "bearer"},
            }
        },
        "paths": {
            "/items": {
                "get": {"security": [{"MissingScheme": []}]},
            }
        },
    }
    p = tmp_path / "openapi.json"
    p.write_text(json.dumps(spec), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--spec", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "OAS-UNDEFINED-SEC-SCHEME",
        "OAS-APIKEY-IN-QUERY",
        "OAS-BEARER-NO-FORMAT",
        "OAS-OAUTH-LEGACY-FLOW",
        "OAS-OAUTH-HTTP-URL",
        "OAS-UNUSED-SEC-SCHEME",
    }.issubset(ids)
