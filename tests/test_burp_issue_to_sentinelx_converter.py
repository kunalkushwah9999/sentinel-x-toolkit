from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "burp_issue_to_sentinelx_converter.py"


def test_converts_burp_xml_issues_strips_html_and_drops_raw_http(tmp_path: Path) -> None:
    secret_cookie = "session=DO_NOT_LEAK_BURP_COOKIE"
    xml = f"""<?xml version="1.0"?>
<issues>
  <issue>
    <type>1049088</type>
    <name>Cross-site request forgery</name>
    <host>https://app.example.test</host>
    <path>/account/email</path>
    <severity>Medium</severity>
    <confidence>Firm</confidence>
    <issueBackground>&lt;p&gt;Missing CSRF token.&lt;/p&gt;</issueBackground>
    <remediationBackground>&lt;b&gt;Use SameSite + token.&lt;/b&gt;</remediationBackground>
    <vulnerabilityClassifications>&lt;ul&gt;&lt;li&gt;CWE-352&lt;/li&gt;&lt;/ul&gt;</vulnerabilityClassifications>
    <requestresponse><request>{secret_cookie}</request></requestresponse>
  </issue>
</issues>"""
    xp = tmp_path / "issues.xml"
    xp.write_text(xml, encoding="utf-8")

    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(xp), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    assert secret_cookie not in proc.stdout
    data = json.loads(proc.stdout)
    assert len(data["findings"]) == 1
    f = data["findings"][0]
    assert f["rule_id"] == "BURP-1049088"
    assert f["cwe"] == "CWE-352"
    assert f["status"] == "potential"
    assert f["severity"] == "medium"
    assert f["confidence"] == "medium"
    assert "<p>" not in f["description"]


def test_wrong_root_tag_exits_2(tmp_path: Path) -> None:
    xp = tmp_path / "wrong.xml"
    xp.write_text("<items><item/></items>", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(xp)], capture_output=True, text=True)
    assert proc.returncode == 2
