from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "keycloak_auth0_oidc_config_auditor.py"


def test_detects_keycloak_oidc_misconfigs(tmp_path: Path) -> None:
    cfg = {
        "sslRequired": "none",
        "clients": [
            {
                "clientId": "spa",
                "publicClient": True,
                "redirectUris": ["https://app.example.test/*"],
                "webOrigins": ["*"],
                "implicitFlowEnabled": True,
                "directAccessGrantsEnabled": True,
                "attributes": {},
            }
        ],
    }
    p = tmp_path / "realm.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {
        "OIDC-CFG-SSL-NONE",
        "OIDC-CFG-WILDCARD-REDIRECT",
        "OIDC-CFG-WILDCARD-WEBORIGIN",
        "OIDC-CFG-IMPLICIT-ON",
        "OIDC-CFG-ROPC-ON",
        "OIDC-CFG-PUBLIC-NO-PKCE",
    }.issubset(ids)
