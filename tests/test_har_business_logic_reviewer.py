from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/13_web_api_elite/har_business_logic_reviewer.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_client_price_negative_qty_dup_and_sequence_gap_redacted(tmp_path: Path) -> None:
    har = {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "POST",
                        "url": "https://shop.example.test/api/order/confirm",
                        "headers": [],
                        "postData": {"text": '{"price":99991,"quantity":-2,"plan":"enterprise"}'},
                    }
                },
                {
                    "request": {
                        "method": "POST",
                        "url": "https://shop.example.test/api/order/confirm",
                        "headers": [],
                        "postData": {"text": '{"quantity":1}'},
                    }
                },
            ]
        }
    }
    p = tmp_path / "flow.har"
    p.write_text(json.dumps(har), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    assert "99991" not in res.stdout
    assert "enterprise" not in res.stdout
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "HAR-BUSL-NO-IDEMPOTENCY",
        "HAR-BUSL-SEQUENCE-GAP",
        "HAR-BUSL-CLIENT-TRUST-PARAM",
        "HAR-BUSL-NONPOSITIVE-QTY",
        "HAR-BUSL-DUPLICATE-MUTATION",
    } <= rules
