from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/13_web_api_elite/burp_authz_diff_analyzer.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_bola_and_unauth_exposure_without_leaking_values(tmp_path: Path) -> None:
    owner = tmp_path / "owner.txt"
    other = tmp_path / "other.txt"
    unauth = tmp_path / "unauth.txt"
    body = '{"id":101,"email":"SYNTH_PRIVATE_EMAIL@example.test","invoice_total":450}'
    owner.write_text(f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{body}", encoding="utf-8")
    other.write_text(f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{body}", encoding="utf-8")
    unauth.write_text("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{\"error\":\"denied\"}", encoding="utf-8")

    res = _run("--owner", str(owner), "--other", str(other), "--unauth", str(unauth), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    assert "SYNTH_PRIVATE_EMAIL" not in res.stdout
    data = json.loads(res.stdout)
    assert any(f["rule_id"] == "AUTHZ-DIFF-BOLA-INDICATOR" for f in data["findings"])
    unauth_cmp = [c for c in data["metadata"]["comparisons"] if c["probe_role"] == "unauthenticated"][0]
    assert unauth_cmp["access_control_observation"] == "properly_rejected"
