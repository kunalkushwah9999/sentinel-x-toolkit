"""Tests for scripts/09_validation_evidence/evidence_bundle_manifest.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("evidence_bundle_manifest", ROOT / "scripts/09_validation_evidence/evidence_bundle_manifest.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_manifest_creation_and_symlink_escape_block(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "a.txt").write_text("alpha", encoding="utf-8")
    (bundle / "sub").mkdir()
    (bundle / "sub" / "b.json").write_text('{"ok": true}', encoding="utf-8")
    out = tmp_path / "manifest.json"
    assert MOD.main(["--dir", str(bundle), "--output", str(out), "--assessment", "QA-1"]) == 0
    m = json.loads(out.read_text(encoding="utf-8"))
    assert m["file_count"] == 2
    assert [f["path"] for f in m["files"]] == ["a.txt", "sub/b.json"]
    assert len(m["manifest_digest_sha256"]) == 64

    outside = tmp_path / "outside.txt"
    outside.write_text("nope", encoding="utf-8")
    (bundle / "escape.txt").symlink_to(outside)
    assert MOD.main(["--dir", str(bundle), "--output", str(out)]) == 2
