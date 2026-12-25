from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "idor_parameter_binding_ast_auditor.py"


def test_detects_missing_ownership_check_and_ignores_guarded(tmp_path: Path) -> None:
    app = tmp_path / "routes.py"
    app.write_text(
        "\n".join(
            [
                "@app.get('/orders/{order_id}')",
                "def get_order(order_id: int):",
                "    return Order.objects.get(id=order_id)",
                "",
                "@app.get('/invoices/{invoice_id}')",
                "def get_invoice(invoice_id: int, current_user):",
                "    return Invoice.objects.get(id=invoice_id, owner_id=current_user.id)",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(app), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    findings = json.loads(proc.stdout)["findings"]
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "IDOR-AST-MISSING-OWNERSHIP-GUARD"
    assert findings[0]["evidence"]["function"] == "get_order"
