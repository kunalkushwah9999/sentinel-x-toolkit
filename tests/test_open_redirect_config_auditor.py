from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/02_http_web/open_redirect_config_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_regex_and_host_pitfalls(tmp_path: Path) -> None:
    cfg = {
        "allowed_hosts": ["*.example.test", "http://app.example.test", "https://good.example.test@evil.test", "https://app.example.test"],
        "allowed_patterns": [r"https://app.example.test", r"^https://trusted.example.test/.*", r"[unclosed"],
    }
    p = tmp_path / "allow.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "OPENREDIR-WILDCARD-HOST",
        "OPENREDIR-HTTP-ENTRY",
        "OPENREDIR-USERINFO-ENTRY",
        "OPENREDIR-PREFIX-ORIGIN-NOTE",
        "OPENREDIR-UNANCHORED-START",
        "OPENREDIR-UNANCHORED-END",
        "OPENREDIR-UNESCAPED-DOT",
        "OPENREDIR-INVALID-REGEX",
    } <= rules


def test_strict_config_and_txt_mode(tmp_path: Path) -> None:
    cfg = {"allowed_hosts": ["app.example.test"], "allowed_patterns": [r"^https://app\.example\.test(?:/.*)?$"]}
    p = tmp_path / "strict.json"
    p.write_text(json.dumps(cfg), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 0
    assert json.loads(res.stdout)["findings"] == []

    txt = tmp_path / "hosts.txt"
    txt.write_text("# comment\n*.bad.test\n", encoding="utf-8")
    res_txt = _run("--input", str(txt), "--format", "json")
    assert res_txt.returncode == 0
    assert any(f["rule_id"] == "OPENREDIR-WILDCARD-HOST" for f in json.loads(res_txt.stdout)["findings"])
