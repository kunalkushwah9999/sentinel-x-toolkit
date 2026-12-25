"""Tests for scripts/11_utilities/symlink_escape_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("symlink_escape_auditor", ROOT / "scripts/11_utilities/symlink_escape_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_symlink_auditor_detects_escape_broken_and_loop(tmp_path: Path) -> None:
    root = tmp_path / "ws"
    root.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("out", encoding="utf-8")
    (root / "escape").symlink_to(outside)
    (root / "broken").symlink_to(root / "missing.txt")
    (root / "loop_a").symlink_to(root / "loop_b")
    (root / "loop_b").symlink_to(root / "loop_a")
    (root / "etc_link").symlink_to("/etc/hosts")

    out = tmp_path / "sym.json"
    rc = MOD.main(["--root", str(root), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "SYMLINK-ROOT-ESCAPE" in rules
    assert "SYMLINK-SENSITIVE-ESCAPE" in rules
    assert "SYMLINK-BROKEN" in rules
    assert "SYMLINK-LOOP" in rules
