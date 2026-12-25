from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "caddy_traefik_proxy_security_auditor.py"


def test_detects_caddy_and_traefik_risks(tmp_path: Path) -> None:
    (tmp_path / "traefik.yml").write_text("api:\n  insecure: true\nserversTransport:\n  insecureSkipVerify: true\n", encoding="utf-8")
    (tmp_path / "Caddyfile").write_text("auto_https off\nfile_server browse\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {"TRAEFIK-API-INSECURE", "PROXY-TLS-SKIP-VERIFY", "CADDY-BROWSE-ON", "CADDY-AUTO-HTTPS-OFF"}.issubset(ids)
