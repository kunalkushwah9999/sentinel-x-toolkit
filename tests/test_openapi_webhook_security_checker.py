"""Tests for scripts/04_api_openapi/openapi_webhook_security_checker.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("openapi_webhook_security_checker", ROOT / "scripts/04_api_openapi/openapi_webhook_security_checker.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_webhooks_and_callbacks_audited(tmp_path: Path) -> None:
    spec = tmp_path / "wh.json"
    spec.write_text(
        json.dumps(
            {
                "openapi": "3.1.0",
                "webhooks": {
                    "orderPaid": {"post": {"responses": {"200": {"description": "ok"}}}}
                },
                "paths": {
                    "/webhooks/stripe": {
                        "post": {
                            "parameters": [
                                {"name": "Stripe-Signature", "in": "header"},
                                {"name": "X-Timestamp", "in": "header"},
                            ],
                            "responses": {"200": {"description": "ok"}, "401": {"description": "bad sig"}},
                            "callbacks": {
                                "notify": {"http://client.example.test/cb": {"post": {"responses": {"200": {"description": "ok"}}}}}
                            },
                        }
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "wh_out.json"
    rc = MOD.main(["--spec", str(spec), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "WEBHOOK-NO-SIGNATURE-OR-AUTH" in rules
    assert "WEBHOOK-CALLBACK-HTTP" in rules
    assert "WEBHOOK-NO-REPLAY-HEADER" in rules
