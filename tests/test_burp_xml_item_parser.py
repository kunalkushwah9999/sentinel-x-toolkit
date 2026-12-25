from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/13_web_api_elite/burp_xml_item_parser.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_parses_burp_xml_redacts_secrets_and_blocks_xxe(tmp_path: Path) -> None:
    req = base64.b64encode(
        b'POST /api/orders?token=RAW_QTOK_99 HTTP/1.1\r\n'
        b'Host: app.example.test\r\n'
        b'Authorization: Bearer RAW_JWT_88\r\n'
        b'Cookie: sid=RAW_COOKIE_77\r\n'
        b'Content-Type: application/json\r\n\r\n'
        b'{"item":"book","secret":"RAW_BODY_66"}'
    ).decode("ascii")
    resp = base64.b64encode(
        b'HTTP/1.1 200 OK\r\nSet-Cookie: sid=RESP_COOKIE_55; Secure\r\nContent-Type: application/json\r\n\r\n{"order_id":1}'
    ).decode("ascii")
    xml_f = tmp_path / "burp.xml"
    xml_f.write_text(
        f'<?xml version="1.0"?><items burpVersion="2026.1"><item>'
        f'<url>http://app.example.test/api/orders?token=RAW_QTOK_99</url>'
        f'<host>app.example.test</host><method>POST</method><status>200</status>'
        f'<mimetype>JSON</mimetype><request base64="true">{req}</request>'
        f'<response base64="true">{resp}</response></item></items>',
        encoding="utf-8",
    )
    res = _run("--input", str(xml_f), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    for secret in ("RAW_QTOK_99", "RAW_JWT_88", "RAW_COOKIE_77", "RAW_BODY_66", "RESP_COOKIE_55"):
        assert secret not in res.stdout
    data = json.loads(res.stdout)
    assert data["metadata"]["items"][0]["request_json_keys"] == ["item", "secret"]
    rules = {f["rule_id"] for f in data["findings"]}
    assert {"BURP-PLAINTEXT-HTTP", "BURP-SENSITIVE-QUERY-PARAM"} <= rules

    xxe = tmp_path / "xxe.xml"
    xxe.write_text('<!DOCTYPE foo [<!ENTITY x SYSTEM "file:///etc/passwd">]><items/>', encoding="utf-8")
    assert _run("--input", str(xxe)).returncode != 0
