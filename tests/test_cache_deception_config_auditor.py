from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/13_web_api_elite/cache_deception_config_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_wcd_nginx_and_har_risks(tmp_path: Path) -> None:
    ngx = tmp_path / "nginx.conf"
    ngx.write_text(
        "\n".join([
            "location ~* \\.(css|js|png)$ {",
            "  proxy_cache mycache;",
            "  proxy_ignore_headers Cache-Control;",
            "}",
            "proxy_set_header X-Forwarded-Host $http_x_forwarded_host;",
            "merge_slashes off;",
        ]),
        encoding="utf-8",
    )
    r1 = _run("--input", str(ngx), "--format", "json", "--fail-on-findings")
    assert r1.returncode == 1
    rules1 = {f["rule_id"] for f in json.loads(r1.stdout)["findings"]}
    assert {"CACHE-WCD-EXTENSION-RULE", "CACHE-IGNORE-ORIGIN-HEADERS", "CACHE-UNKEYED-HEADER-FWD", "CACHE-PATH-NORM-MISMATCH"} <= rules1

    har = tmp_path / "auth.har"
    har.write_text(
        json.dumps({
            "log": {
                "entries": [
                    {
                        "request": {"url": "https://app.example.test/api/me", "headers": [{"name": "Authorization", "value": "Bearer SECRET"}]},
                        "response": {"headers": [{"name": "X-Cache", "value": "HIT"}]},
                    }
                ]
            }
        }),
        encoding="utf-8",
    )
    r2 = _run("--input", str(har), "--format", "json", "--fail-on-findings")
    assert r2.returncode == 1
    assert "SECRET" not in r2.stdout
    assert json.loads(r2.stdout)["findings"][0]["rule_id"] == "CACHE-WCD-AUTH-HIT"
