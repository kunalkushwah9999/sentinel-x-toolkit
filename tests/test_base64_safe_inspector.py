from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/11_utilities/base64_safe_inspector.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_classifies_jwt_json_flags_secret_hint_and_redacts_payload() -> None:
    raw_json = '{"alg":"HS256","typ":"JWT","secret":"TOPSECRETVALUE99"}'
    enc = base64.urlsafe_b64encode(raw_json.encode("utf-8")).decode("ascii").rstrip("=")
    res = _run("--text", enc, "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    assert "TOPSECRETVALUE99" not in res.stdout
    data = json.loads(res.stdout)
    assert data["metadata"]["encoding"] == "base64url"
    assert data["metadata"]["classification"] == "jwt_json_object"
    assert data["findings"][0]["rule_id"] == "B64-SENSITIVE-HINT"
