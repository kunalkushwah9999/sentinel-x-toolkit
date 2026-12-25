from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "nginx_location_alias_traversal_auditor.py"


def test_detects_alias_off_by_slash_and_header_shadowing(tmp_path: Path) -> None:
    cfg = tmp_path / "nginx.conf"
    cfg.write_text(
        "\n".join(
            [
                "merge_slashes off;",
                "autoindex on;",
                "add_header X-Frame-Options DENY;",
                "location /static {",
                "    alias /var/www/static/;",
                "    add_header Cache-Control public;",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(cfg), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {
        "NGINX-MERGE-SLASHES-OFF",
        "NGINX-AUTOINDEX-ON",
        "NGINX-ALIAS-OFF-BY-SLASH",
        "NGINX-ADD-HEADER-SHADOWING",
    }.issubset(ids)
