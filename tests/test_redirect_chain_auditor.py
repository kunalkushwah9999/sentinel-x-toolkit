from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/02_http_web/redirect_chain_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_downgrade_loop_crlf_and_cross_origin(tmp_path: Path) -> None:
    chain = [
        {"url": "https://app.example.test/login", "status": 301, "location": "http://app.example.test/next"},
        {"url": "http://app.example.test/next", "status": 302, "location": "//cdn.other.test/go"},
        {"url": "https://cdn.other.test/go", "status": 302, "location": "https://app.example.test/login\r\nX-Injected: 1"},
        {"url": "https://app.example.test/login", "status": 200},
    ]
    path = tmp_path / "chain.json"
    path.write_text(json.dumps(chain), encoding="utf-8")

    res = _run("--input", str(path), "--max-hops", "3", "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "REDIR-CHAIN-TOO-LONG",
        "REDIR-HTTPS-DOWNGRADE",
        "REDIR-PERMANENT-ON-AUTH",
        "REDIR-PROTOCOL-RELATIVE",
        "REDIR-CROSS-ORIGIN-HOP",
        "REDIR-CRLF-IN-LOCATION",
        "REDIR-LOOP-DETECTED",
    } <= rules


def test_clean_chain_and_invalid_input(tmp_path: Path) -> None:
    clean = tmp_path / "clean.json"
    clean.write_text(
        json.dumps([
            {"url": "https://app.example.test/old", "status": 302, "location": "https://app.example.test/new"},
            {"url": "https://app.example.test/new", "status": 200},
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(clean), "--format", "json", "--fail-on-findings")
    assert res.returncode == 0

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"not": "a list"}), encoding="utf-8")
    assert _run("--input", str(bad)).returncode == 2
