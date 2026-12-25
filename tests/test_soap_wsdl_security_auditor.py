from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "soap_wsdl_security_auditor.py"


def test_audits_wsdl_endpoints_rpc_encoded_params_and_wsse(tmp_path: Path) -> None:
    wsdl = """<?xml version="1.0"?>
<definitions xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/">
  <types><element name="xpathQuery"/></types>
  <binding name="B" style="rpc"><operation name="Search"><input><soap:body use="encoded"/></input></operation></binding>
  <service><port><soap:address location="http://soap.example.test/ws"/></port></service>
</definitions>"""
    p = tmp_path / "svc.wsdl"
    p.write_text(wsdl, encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(p), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "SOAP-PLAINTEXT-ENDPOINT",
        "SOAP-LEGACY-RPC-STYLE",
        "SOAP-ENCODED-USE",
        "SOAP-SENSITIVE-PARAM-REVIEW",
        "SOAP-NO-WS-SECURITY-POLICY",
    }.issubset(ids)
