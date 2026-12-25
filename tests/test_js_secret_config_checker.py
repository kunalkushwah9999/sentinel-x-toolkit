"""Tests for scripts/06_js_frontend/js_secret_config_checker.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("js_secret_config_checker", ROOT / "scripts/06_js_frontend/js_secret_config_checker.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_public_prefix_env_checker_redacts_values(tmp_path: Path) -> None:
    secret_val = "DoNotEmitViteSecret99"
    env_f = tmp_path / ".env.production"
    env_f.write_text(
        f"VITE_API_SECRET={secret_val}\nNEXT_PUBLIC_SERVICE_ROLE=abc\nVITE_APP_TITLE=Demo\n",
        encoding="utf-8",
    )
    out = tmp_path / "env.json"
    assert MOD.main(["--input", str(tmp_path), "--format", "json", "--output", str(out), "--fail-on-findings"]) == 1
    raw = out.read_text(encoding="utf-8")
    assert secret_val not in raw
    titles = [f["title"] for f in json.loads(raw)["findings"]]
    assert len(titles) == 2
    assert any("VITE_API_SECRET" in t for t in titles)
    assert any("NEXT_PUBLIC_SERVICE_ROLE" in t for t in titles)
