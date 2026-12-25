from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "web_cache_proxy_header_misconfig_auditor.py"


def test_detects_cache_proxy_misconfigs(tmp_path: Path) -> None:
    cfg = tmp_path / "nginx.conf"
    cfg.write_text(
        "\n".join(
            [
                "proxy_ignore_headers Set-Cookie Cache-Control;",
                "proxy_cache_methods GET HEAD POST;",
                'proxy_cache_key "$request_uri";',
                "location /api/ { proxy_cache_valid 200 10m; }",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(cfg), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "CACHE-IGNORE-SECURITY-HDRS",
        "CACHE-METHODS-POST",
        "CACHE-KEY-MISSING-HOST",
        "CACHE-SENSITIVE-LOCATION-VALID",
    }.issubset(ids)
