"""Tests for scripts/01_passive_recon/asset_scope_inventory.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("asset_scope_inventory", ROOT / "scripts/01_passive_recon/asset_scope_inventory.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_inventory_dedup_and_scope(tmp_path: Path) -> None:
    assets = tmp_path / "assets.txt"
    assets.write_text(
        "# comment\napp.example.test\nAPP.EXAMPLE.TEST\nhttps://app.example.test/api\nother.example.net\n192.0.2.10\nnot a valid host!\n",
        encoding="utf-8",
    )
    scope = tmp_path / "scope.json"
    scope.write_text(
        json.dumps({"approved_domains": ["app.example.test"], "approved_cidrs": ["192.0.2.0/24"], "approved_protocols": ["https"]}),
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    rc = MOD.main(["--input", str(assets), "--scope", str(scope), "--format", "json", "--output", str(out)])
    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["metadata"]["duplicates_removed"] == 1
    assert data["metadata"]["in_scope_count"] == 3
    assert data["metadata"]["out_of_scope_count"] == 1
    assert data["metadata"]["invalid_entries"] == 1


def test_inventory_missing_file() -> None:
    assert MOD.main(["--input", "/nonexistent/assets.txt"]) == 2
