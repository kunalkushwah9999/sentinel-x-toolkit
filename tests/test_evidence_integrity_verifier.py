"""Tests for scripts/09_validation_evidence/evidence_integrity_verifier.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MSPEC = importlib.util.spec_from_file_location("evidence_bundle_manifest", ROOT / "scripts/09_validation_evidence/evidence_bundle_manifest.py")
assert MSPEC and MSPEC.loader
MMOD = importlib.util.module_from_spec(MSPEC)
MSPEC.loader.exec_module(MMOD)

VSPEC = importlib.util.spec_from_file_location("evidence_integrity_verifier", ROOT / "scripts/09_validation_evidence/evidence_integrity_verifier.py")
assert VSPEC and VSPEC.loader
VMOD = importlib.util.module_from_spec(VSPEC)
VSPEC.loader.exec_module(VMOD)


def test_integrity_verifier_pass_and_tamper_detection(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    f1 = bundle / "a.txt"
    f1.write_text("alpha", encoding="utf-8")
    manifest = tmp_path / "manifest.json"
    assert MMOD.main(["--dir", str(bundle), "--output", str(manifest)]) == 0
    assert VMOD.main(["--dir", str(bundle), "--manifest", str(manifest)]) == 0

    # Tamper content + drop unexpected extra file
    f1.write_text("TAMPERED", encoding="utf-8")
    (bundle / "extra.txt").write_text("sneaky", encoding="utf-8")
    out = tmp_path / "verify.json"
    rc = VMOD.main(["--dir", str(bundle), "--manifest", str(manifest), "--format", "json", "--output", str(out)])
    assert rc == 1
    kinds = {i["kind"] for i in json.loads(out.read_text(encoding="utf-8"))["issues"]}
    assert "sha256_mismatch" in kinds
    assert "unexpected_extra_file" in kinds

    # Unsafe traversal path in manifest JSON
    bad_m = tmp_path / "bad.json"
    bad_m.write_text(json.dumps({"files": [{"path": "../etc/passwd", "sha256": "00"}]}), encoding="utf-8")
    assert VMOD.main(["--dir", str(bundle), "--manifest", str(bad_m)]) == 1
