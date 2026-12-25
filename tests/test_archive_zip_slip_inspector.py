"""Tests for scripts/11_utilities/archive_zip_slip_inspector.py."""

from __future__ import annotations

import importlib.util
import io
import json
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("archive_zip_slip_inspector", ROOT / "scripts/11_utilities/archive_zip_slip_inspector.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_zip_slip_duplicate_and_ratio_detection(tmp_path: Path) -> None:
    zpath = tmp_path / "risky.zip"
    with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../../evil.txt", b"x")
        zf.writestr("safe.txt", b"1")
        zf.writestr("safe.txt", b"2")
        zf.writestr("big.txt", b"A" * (1024 * 1024 + 100))  # very high compression ratio
    out = tmp_path / "zip.json"
    rc = MOD.main(["--input", str(zpath), "--max-ratio", "50", "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "ARCHIVE-ZIPSLIP-TRAVERSAL_DOTDOT" in rules
    assert "ARCHIVE-DUPLICATE-MEMBER" in rules
    assert "ARCHIVE-HIGH-COMPRESSION-RATIO" in rules


def test_tar_escaping_symlink_and_abs_path(tmp_path: Path) -> None:
    tpath = tmp_path / "risky.tar.gz"
    with tarfile.open(tpath, "w:gz") as tf:
        data = b"hello"
        info = tarfile.TarInfo("/abs/file.txt")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))

        sym = tarfile.TarInfo("dir/escape_link")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "../../etc/shadow"
        tf.addfile(sym)
    out = tmp_path / "tar.json"
    rc = MOD.main(["--input", str(tpath), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "ARCHIVE-ZIPSLIP-ABSOLUTE_PATH" in rules
    assert "ARCHIVE-ESCAPING-LINK" in rules
