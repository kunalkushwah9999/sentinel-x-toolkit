from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/13_web_api_elite/http_smuggling_proxy_config_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_proxy_desync_weakening_directives(tmp_path: Path) -> None:
    cfg = tmp_path / "proxy.conf"
    cfg.write_text(
        "\n".join([
            "ignore_invalid_headers off;",
            "underscores_in_headers on;",
            "proxy_http_version 1.0;",
            "option accept-invalid-http-request",
            "HttpProtocolOptions Unsafe",
            "allow_chunked_length: true",
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(cfg), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "SMUGGLE-NGX-INVALID-HEADERS",
        "SMUGGLE-NGX-UNDERSCORES",
        "SMUGGLE-NGX-HTTP10-UPSTREAM",
        "SMUGGLE-HAPROXY-ACCEPT-INVALID",
        "SMUGGLE-APACHE-PROTOCOL-UNSAFE",
        "SMUGGLE-ENVOY-ALLOW-CHUNKED-CL",
    } <= rules
