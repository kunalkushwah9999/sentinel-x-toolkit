from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/04_api_openapi/api_gateway_route_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_audits_kong_declarative_routes(tmp_path: Path) -> None:
    cfg = {
        "services": [
            {
                "name": "orders",
                "protocol": "http",
                "routes": [
                    {
                        "name": "admin-route",
                        "paths": ["/admin/orders"],
                        "protocols": ["http"],
                        "plugins": [{"name": "cors", "config": {"origins": ["*"], "credentials": True}}],
                    }
                ],
            }
        ]
    }
    p = tmp_path / "kong.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "GW-HTTP-ONLY-ROUTE",
        "GW-HTTP-UPSTREAM",
        "GW-ROUTE-NO-AUTH",
        "GW-ROUTE-NO-RATELIMIT",
        "GW-SENSITIVE-PATH-EXPOSED",
        "GW-CORS-WILDCARD-CREDS",
    } <= rules
