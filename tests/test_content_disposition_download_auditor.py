from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "content_disposition_download_auditor.py"


def test_detects_inline_dynamic_filename_and_missing_nosniff(tmp_path: Path) -> None:
    f = tmp_path / "dl.py"
    f.write_text(
        "\n".join(
            [
                "def download(name):",
                "    resp = send_file(name)",
                "    resp.headers['Content-Disposition'] = 'inline'",
                "    hdr = f'attachment; filename={name}'",
                "    return resp, hdr",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(f), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "DL-INLINE-CONTENT-DISPOSITION",
        "DL-DYNAMIC-FILENAME-HEADER",
        "DL-MISSING-NOSNIFF",
    }.issubset(ids)
