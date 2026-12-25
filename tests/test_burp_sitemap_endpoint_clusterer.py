from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "burp_sitemap_endpoint_clusterer.py"


def test_clusters_ids_strips_query_and_flags_parallel_versions(tmp_path: Path) -> None:
    secret_q = "SENSITIVE_QUERY_TOKEN_999"
    har = {
        "log": {
            "entries": [
                {"request": {"method": "GET", "url": f"https://api.example.test/v1/users/101/invoices/9f1c2e3a-4b5c-4d6e-8f9a-0b1c2d3e4f5a?token={secret_q}"}},
                {"request": {"method": "GET", "url": "https://api.example.test/v1/users/102/invoices/11111111-2222-3333-4444-555555555555"}},
                {"request": {"method": "GET", "url": "https://api.example.test/v2/users/205/invoices/11111111-2222-3333-4444-555555555555"}},
                {"request": {"method": "GET", "url": "https://api.example.test/docs/65f1a2b3c4d5e6f708192a3b"}},
            ]
        }
    }
    har_path = tmp_path / "traffic.har"
    har_path.write_text(json.dumps(har), encoding="utf-8")

    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(har_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    assert secret_q not in proc.stdout
    data = json.loads(proc.stdout)
    templates = {c["template"] for c in data["metadata"]["clusters"]}
    assert "/v1/users/{int}/invoices/{uuid}" in templates
    assert "/v2/users/{int}/invoices/{uuid}" in templates
    assert "/docs/{hex24}" in templates
    ids = {f["rule_id"] for f in data["findings"]}
    assert "CLUSTER-BOLA-INT-ID" in ids
    assert "CLUSTER-PARALLEL-VERSIONS" in ids


def test_burp_xml_input(tmp_path: Path) -> None:
    xml = (
        '<?xml version="1.0"?><items>'
        '<item><method>DELETE</method><url>https://api.example.test/orders/55</url></item>'
        '</items>'
    )
    xp = tmp_path / "burp.xml"
    xp.write_text(xml, encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(xp), "--format", "json"], capture_output=True, text=True)
    assert proc.returncode == 0
    meta = json.loads(proc.stdout)["metadata"]
    assert meta["unique_clusters"] == 1
    assert meta["clusters"][0]["template"] == "/orders/{int}"
