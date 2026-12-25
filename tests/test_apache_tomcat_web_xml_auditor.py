from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "apache_tomcat_web_xml_auditor.py"


def test_audits_tomcat_web_xml_settings(tmp_path: Path) -> None:
    xml = "<web-app><session-config><session-timeout>120</session-timeout></session-config><security-constraint><web-resource-collection><http-method>POST</http-method></web-resource-collection></security-constraint></web-app>"
    p = tmp_path / "web.xml"
    p.write_text(xml, encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {
        "WEBXML-COOKIE-NO-HTTPONLY",
        "WEBXML-COOKIE-NO-SECURE",
        "WEBXML-LONG-SESSION-TIMEOUT",
        "WEBXML-NO-ERROR-PAGE",
        "WEBXML-HTTP-METHOD-CONSTRAINT",
    }.issubset(ids)
