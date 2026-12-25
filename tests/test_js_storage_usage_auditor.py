"""Tests for scripts/06_js_frontend/js_storage_usage_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("js_storage_usage_auditor", ROOT / "scripts/06_js_frontend/js_storage_usage_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_storage_auditor_flags_sensitive_keys_only(tmp_path: Path) -> None:
    js = tmp_path / "store.js"
    js.write_text(
        "\n".join(
            [
                "localStorage.setItem('access_token', tokVal);",
                "sessionStorage.jwt = rawJwt;",
                "localStorage.setItem('theme', 'dark');",
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "st.json"
    rc = MOD.main(["--input", str(js), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["metadata"]["storage_writes_seen"] == 3
    assert len(data["findings"]) == 2
    assert "rawJwt" not in out.read_text(encoding="utf-8")
