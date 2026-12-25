from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "payment_webhook_amount_integrity_auditor.py"


def test_detects_client_amount_status_idempotency_and_bounds(tmp_path: Path) -> None:
    bad = tmp_path / "checkout.js"
    bad.write_text(
        "\n".join(
            [
                "async function checkout(req) {",
                "  const amount = req.body.total;",
                "  if (req.query.status === 'success') fulfill();",
                "  return stripe.paymentIntents.create({ amount });",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(bad), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "PAY-CLIENT-TRUSTED-AMOUNT",
        "PAY-CLIENT-STATUS-TRUST",
        "PAY-MISSING-IDEMPOTENCY-KEY",
        "PAY-NO-POSITIVE-BOUNDS",
    }.issubset(ids)

    good = tmp_path / "checkout_ok.js"
    good.write_text(
        "async function checkout(qty, orderId) { if (qty > 0) { const amt = lookupPrice(qty); return stripe.paymentIntents.create({ amount: amt }, { idempotencyKey: orderId }); } }\n",
        encoding="utf-8",
    )
    proc2 = subprocess.run([sys.executable, str(SCRIPT), "--input", str(good), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc2.returncode == 0
    assert json.loads(proc2.stdout)["findings"] == []
