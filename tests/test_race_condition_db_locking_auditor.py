from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "race_condition_db_locking_auditor.py"


def test_flags_unprotected_toctou_and_allows_locked(tmp_path: Path) -> None:
    bad = tmp_path / "wallet.py"
    bad.write_text(
        "\n".join(
            [
                "def withdraw(wallet, amount):",
                "    if wallet.balance >= amount:",
                "        wallet.balance -= amount",
                "        wallet.save()",
            ]
        ),
        encoding="utf-8",
    )
    good = tmp_path / "wallet_safe.py"
    good.write_text(
        "\n".join(
            [
                "def withdraw(Model, wid, amount):",
                "    wallet = Model.objects.select_for_update().get(id=wid)",
                "    if wallet.balance >= amount:",
                "        wallet.balance -= amount",
                "        wallet.save()",
            ]
        ),
        encoding="utf-8",
    )
    js_bad = tmp_path / "coupon.js"
    js_bad.write_text("async function redeem(coupon) { if (coupon.uses_left > 0) { coupon.uses_left -= 1; await coupon.save(); } }\n", encoding="utf-8")

    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    findings = json.loads(proc.stdout)["findings"]
    ids = {f["rule_id"] for f in findings}
    targets = " ".join(f["target"] for f in findings)
    assert "RACE-TOCTOU-UNPROTECTED-UPDATE" in ids
    assert "RACE-JS-TOCTOU-REVIEW" in ids
    assert "wallet_safe.py" not in targets
