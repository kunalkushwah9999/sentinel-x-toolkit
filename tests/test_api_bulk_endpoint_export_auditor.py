from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "api_bulk_endpoint_export_auditor.py"


def test_detects_bulk_id_no_scope_no_cap_and_csv_formula(tmp_path: Path) -> None:
    f = tmp_path / "export.py"
    f.write_text(
        "\n".join(
            [
                "def bulk_export(ids, out):",
                "    rows = Invoice.objects.filter(id__in=ids)",
                "    w = csv.writer(out)",
                "    w.writerow(rows)",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(f), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {"BULK-ID-NO-TENANT-SCOPE", "BULK-NO-BATCH-CAP", "CSV-FORMULA-INJECTION-RISK"}.issubset(ids)
