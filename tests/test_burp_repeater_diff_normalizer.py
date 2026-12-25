from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "burp_repeater_diff_normalizer.py"


def test_diffs_responses_ignores_volatile_and_redacts_secrets(tmp_path: Path) -> None:
    base_secret = "session=BASE_SECRET_TOKEN_XYZ"
    mod_secret = "session=MOD_SECRET_TOKEN_ABC"
    base_body_secret = "super_private_value_1"
    base = tmp_path / "base.txt"
    mod = tmp_path / "mod.txt"
    base.write_text(
        f"HTTP/1.1 200 OK\r\nDate: Mon, 01 Jan 2026 00:00:00 GMT\r\nX-Request-Id: aaa\r\nSet-Cookie: {base_secret}\r\n\r\n"
        + json.dumps({"user": base_body_secret}),
        encoding="utf-8",
    )
    mod.write_text(
        f"HTTP/1.1 200 OK\r\nDate: Tue, 02 Jan 2026 00:00:00 GMT\r\nX-Request-Id: bbb\r\nSet-Cookie: {mod_secret}\r\nAccess-Control-Allow-Origin: https://evil.test\r\n\r\n"
        + json.dumps({"user": "other", "internal_role": "admin"}),
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--baseline", str(base), "--modified", str(mod), "--format", "json", "--fail-on-findings"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    out = proc.stdout
    # Redaction check: raw cookies & body secret values never emitted
    assert base_secret not in out and mod_secret not in out and base_body_secret not in out

    data = json.loads(out)
    ids = {f["rule_id"] for f in data["findings"]}
    assert "DIFF-JSON-KEYS-ADDED" in ids
    assert "DIFF-CORS-HEADER-CHANGED" in ids
    # Volatile headers ignored
    assert "date" not in data["metadata"]["headers_changed"]
    assert "x-request-id" not in data["metadata"]["headers_changed"]
    assert "set-cookie" not in data["metadata"]["headers_changed"]
    assert data["metadata"]["json_keys_added"] == ["internal_role"]


def test_missing_file_exits_2(tmp_path: Path) -> None:
    proc = subprocess.run([sys.executable, str(SCRIPT), "--baseline", str(tmp_path / "a"), "--modified", str(tmp_path / "b")], capture_output=True, text=True)
    assert proc.returncode == 2
