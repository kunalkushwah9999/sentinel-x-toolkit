from __future__ import annotations

import json
import subprocess
import sys
import zipfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/11_utilities/report_bundle_packager.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_bundles_files_with_sha256_manifest_and_skips_symlinks(tmp_path: Path) -> None:
    r1 = tmp_path / "report.json"
    r1.write_text('{"findings": []}', encoding="utf-8")
    r2 = tmp_path / "summary.md"
    r2.write_text("# Summary\n", encoding="utf-8")
    link = tmp_path / "evil_link.txt"
    link.symlink_to("/etc/hosts")
    out_zip = tmp_path / "bundle.zip"

    res = _run("--inputs", str(r1), str(r2), str(link), "--bundle", str(out_zip), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1  # symlink skipped warning
    assert out_zip.is_file()
    with zipfile.ZipFile(out_zip) as zf:
        names = set(zf.namelist())
        assert {"report.json", "summary.md", "bundle_manifest.json"} == names
        manifest = json.loads(zf.read("bundle_manifest.json"))
        assert manifest["file_count"] == 2
