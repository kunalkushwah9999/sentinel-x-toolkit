from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "coupon_referral_abuse_code_auditor.py"


def test_detects_coupon_and_referral_logic_gaps(tmp_path: Path) -> None:
    (tmp_path / "promo.py").write_text(
        "\n".join(
            [
                "def apply_coupon(request):",
                "    discount = request.json.get('discount')",
                "    return discount",
                "def credit_referral(referrer_id, user_id):",
                "    give_bonus(referrer_id)",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "BUSL-CLIENT-DISCOUNT-VALUE",
        "BUSL-COUPON-NO-EXPIRY",
        "BUSL-COUPON-NO-REDEMPTION-CAP",
        "BUSL-SELF-REFERRAL-CHECK-MISSING",
    }.issubset(ids)
