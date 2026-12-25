from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/02_http_web/nginx_header_baseline_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_nginx_add_header_inheritance_drop(tmp_path: Path) -> None:
    cfg = tmp_path / "nginx.conf"
    cfg.write_text(
        "\n".join([
            "server {",
            "  server_tokens on;",
            "  add_header Strict-Transport-Security 'max-age=31536000' always;",
            "  add_header X-Content-Type-Options nosniff;",
            "  location /api/ {",
            "    add_header Cache-Control no-store;",
            "  }",
            "}",
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(cfg), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"NGX-HDR-SERVER-TOKENS-ON", "NGX-HDR-INHERITANCE-DROP", "NGX-HDR-MISSING-ALWAYS", "NGX-HDR-MISSING-BASELINE"} <= rules
