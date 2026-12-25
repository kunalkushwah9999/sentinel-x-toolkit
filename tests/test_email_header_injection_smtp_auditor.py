from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "email_header_injection_smtp_auditor.py"


def test_detects_smtp_header_tls_and_html_risks(tmp_path: Path) -> None:
    f = tmp_path / "mail.js"
    f.write_text(
        "\n".join(
            [
                "nodemailer.createTransport({ tls: { rejectUnauthorized: false } });",
                "const subject = req.body.subject;",
                "sendMail({ html: `<p>${req.body.msg}</p>` });",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(f), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {"SMTP-TLS-VERIFY-OFF", "EMAIL-HEADER-USER-INPUT", "EMAIL-HTML-BODY-INTERPOLATION"}.issubset(ids)
