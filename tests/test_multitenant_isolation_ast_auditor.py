from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/13_web_api_elite/multitenant_isolation_ast_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_unscoped_orm_queries_and_allows_tenant_filtered_ones(tmp_path: Path) -> None:
    py = tmp_path / "views.py"
    py.write_text(
        "\n".join([
            "def get_invoice(request, invoice_id):",
            "    return Invoice.objects.get(id=invoice_id)",
            "def get_invoice_safe(request, invoice_id):",
            "    return Invoice.objects.get(id=invoice_id, tenant_id=request.tenant_id)",
            "def get_order_sa(session, order_id):",
            "    return session.query(Order).filter_by(id=order_id).first()",
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(py), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    findings = json.loads(res.stdout)["findings"]
    assert not any(":4" in f["target"] for f in findings)
    rules = {f["rule_id"] for f in findings}
    assert rules == {"TENANT-ORM-UNSCOPED-QUERY", "TENANT-SA-UNSCOPED-QUERY"}
