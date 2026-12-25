from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "host_header_routing_config_auditor.py"


def test_detects_host_header_proxy_risks(tmp_path: Path) -> None:
    (tmp_path / "nginx.conf").write_text("server_name _;\nproxy_set_header Host $http_host;\n", encoding="utf-8")
    (tmp_path / "default.vcl").write_text("sub vcl_hash { hash_data(req.url); }\n", encoding="utf-8")
    (tmp_path / "haproxy.cfg").write_text("http-request set-header X-Forwarded-Host %[req.hdr(Host)]\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {
        "HOST-NGINX-HTTP-HOST-FORWARD",
        "HOST-NGINX-CATCHALL-NO-DROP",
        "HOST-VARNISH-HASH-NO-HOST",
        "HOST-HAPROXY-XFH-RAW",
    }.issubset(ids)
