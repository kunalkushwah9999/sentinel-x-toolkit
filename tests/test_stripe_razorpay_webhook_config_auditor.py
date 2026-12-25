from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "stripe_razorpay_webhook_config_auditor.py"


def test_detects_missing_stripe_verify_raw_body_and_dedup(tmp_path: Path) -> None:
    f = tmp_path / "stripe_webhook.js"
    f.write_text("app.post('/hook', (req, res) => { fulfill(req.body); });\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(f), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {"PAYWH-NO-VENDOR-VERIFY", "PAYWH-NO-RAW-BODY", "PAYWH-NO-EVENT-DEDUP"}.issubset(ids)
