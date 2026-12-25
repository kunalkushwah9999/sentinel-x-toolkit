from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "openapi_webhook_callback_ssrf_auditor.py"


def test_detects_unconstrained_callback_url_and_missing_webhook_sig(tmp_path: Path) -> None:
    spec = {
        "openapi": "3.1.0",
        "components": {"schemas": {"Hook": {"properties": {"callback_url": {"type": "string"}}}}},
        "webhooks": {"orderPaid": {"post": {"responses": {"200": {"description": "ok"}}}}},
    }
    p = tmp_path / "oas.json"
    p.write_text(json.dumps(spec), encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--spec", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {"API7-UNCONSTRAINED-URL-PROP", "API7-WEBHOOK-NO-SIG-HEADER"}.issubset(ids)
