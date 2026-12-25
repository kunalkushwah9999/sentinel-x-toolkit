from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/01_passive_recon/tech_fingerprint_log_analyzer.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_summarizes_jsonl_banners_and_flags_legacy(tmp_path: Path) -> None:
    log = tmp_path / "headers.jsonl"
    lines = [
        json.dumps({"url": "https://a.example.test/", "headers": {"Server": "nginx/1.18.0", "X-Powered-By": "PHP/7.4.33"}}),
        json.dumps({"url": "https://b.example.test/", "headers": {"Server": "Apache/2.4.62", "X-Generator": "CustomCMS"}}),
    ]
    log.write_text("\n".join(lines), encoding="utf-8")

    res = _run("--input", str(log), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    data = json.loads(res.stdout)
    assert data["metadata"]["records_analyzed"] == 2
    rules = {f["rule_id"] for f in data["findings"]}
    assert {"TECH-LEGACY-VERSION-BANNER", "TECH-VERSION-DISCLOSURE", "TECH-FRAMEWORK-HEADER"} <= rules


def test_raw_http_header_blocks(tmp_path: Path) -> None:
    raw = tmp_path / "raw.txt"
    raw.write_text("HTTP/1.1 200 OK\nHost: app.example.test\nServer: Caddy\n\nHTTP/1.1 200 OK\nHost: api.example.test\nX-Powered-By: Express 4.19.2\n", encoding="utf-8")
    res = _run("--input", str(raw), "--format", "json")
    assert res.returncode == 0
    assert json.loads(res.stdout)["metadata"]["records_analyzed"] == 2
