from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/02_http_web/apache_header_baseline_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_apache_indexes_trace_tokens_and_missing_always(tmp_path: Path) -> None:
    cfg = tmp_path / "vhost.conf"
    cfg.write_text(
        "\n".join([
            "<VirtualHost *:443>",
            "  ServerTokens Full",
            "  ServerSignature On",
            "  TraceEnable On",
            "  Options +Indexes FollowSymLinks",
            "  Header set X-Content-Type-Options nosniff",
            "  Header always set Access-Control-Allow-Origin '*'",
            "</VirtualHost>",
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(cfg), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "APACHE-SERVER-TOKENS-VERBOSE",
        "APACHE-SERVER-SIGNATURE-ON",
        "APACHE-TRACE-ENABLED",
        "APACHE-DIR-LISTING-ON",
        "APACHE-HDR-MISSING-ALWAYS",
        "APACHE-CORS-WILDCARD",
        "APACHE-HDR-MISSING",
    } <= rules
