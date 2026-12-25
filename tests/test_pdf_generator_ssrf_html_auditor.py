from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "pdf_generator_ssrf_html_auditor.py"


def test_detects_pdf_generator_ssrf_and_lfi_risks(tmp_path: Path) -> None:
    (tmp_path / "pdf.py").write_text("pdfkit.from_string(html, options={'enable-local-file-access': ''})\nweasyprint.HTML(string=html)\n", encoding="utf-8")
    (tmp_path / "p.js").write_text("puppeteer.launch({ args: ['--no-sandbox'] }); page.setContent(h);\n", encoding="utf-8")
    (tmp_path / "d.php").write_text("<?php $dompdf->setOptions(['isRemoteEnabled' => true]); ?>\n", encoding="utf-8")

    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {
        "PDF-WKHTML-LOCAL-FILE-ENABLED",
        "PDF-WEASYPRINT-NO-URL-FETCHER",
        "PDF-BROWSER-NO-SANDBOX",
        "PDF-BROWSER-NO-EGRESS-FILTER",
        "PDF-DOMPDF-REMOTE-ENABLED",
    }.issubset(ids)
