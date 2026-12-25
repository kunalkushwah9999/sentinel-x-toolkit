from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/13_web_api_elite/business_logic_openapi_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_client_price_negative_qty_missing_idempotency_and_freeform_state(tmp_path: Path) -> None:
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "shop", "version": "1"},
        "paths": {
            "/checkout": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "total": {"type": "number"},
                                        "quantity": {"type": "integer"},
                                        "discount": {"type": "number", "readOnly": True},
                                        "status": {"type": "string"},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "ok"}},
                }
            },
            "/coupon/redeem": {
                "post": {"responses": {"200": {"description": "ok"}}}
            },
        },
    }
    p = tmp_path / "shop.json"
    p.write_text(json.dumps(spec), encoding="utf-8")
    res = _run("--spec", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    findings = json.loads(res.stdout)["findings"]
    assert not any("discount" in f["title"] for f in findings)  # readOnly ignored!
    rules = {f["rule_id"] for f in findings}
    assert {
        "BUSL-MISSING-IDEMPOTENCY-KEY",
        "BUSL-MISSING-LIMIT-RESPONSE",
        "BUSL-CLIENT-TRUSTED-FIELD",
        "BUSL-UNBOUNDED-QUANTITY",
        "BUSL-FREEFORM-STATE-TRANSITION",
    } <= rules
