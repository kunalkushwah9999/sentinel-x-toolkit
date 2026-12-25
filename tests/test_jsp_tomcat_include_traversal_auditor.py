from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "jsp_tomcat_include_traversal_auditor.py"


def test_detects_jsp_servlet_and_tomcat_findings(tmp_path: Path) -> None:
    (tmp_path / "p.jsp").write_text('<jsp:include page="<%= p %>" />\n', encoding="utf-8")
    (tmp_path / "S.java").write_text('req.getRequestDispatcher(req.getParameter("v")); new File("/data", req.getParameter("f"));\n', encoding="utf-8")
    (tmp_path / "web.xml").write_text("<param-name>listings</param-name><param-value>true</param-value><param-name>readonly</param-name><param-value>false</param-value>\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "JSP-DYNAMIC-INCLUDE",
        "SERVLET-DYNAMIC-DISPATCHER",
        "JAVA-FILE-TRAVERSAL-NO-CANON",
        "TOMCAT-LISTINGS-ON",
        "TOMCAT-READONLY-FALSE",
    }.issubset(ids)
