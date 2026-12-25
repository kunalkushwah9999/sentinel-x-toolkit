from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/11_utilities/file_magic_mismatch_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_disguised_elf_and_html_and_allows_real_png(tmp_path: Path) -> None:
    (tmp_path / "evil.png").write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 16)
    (tmp_path / "xss.jpg").write_bytes(b"<!DOCTYPE html><script>alert(1)</script>")
    (tmp_path / "real.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)

    res = _run("--input", str(tmp_path), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    flagged = {f["target"] for f in json.loads(res.stdout)["findings"]}
    assert flagged == {"evil.png", "xss.jpg"}
