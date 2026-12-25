from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "file_upload_handler_auditor.py"


def test_flags_unsafe_upload_and_allows_safe_upload(tmp_path: Path) -> None:
    bad = tmp_path / "upload_bad.py"
    bad.write_text(
        "\n".join(
            [
                "def upload_avatar(request):",
                "    allowed_types = ['image/png', 'image/svg+xml']",
                "    f = request.files['avatar']",
                "    if f.content_type == 'image/png':",
                "        f.save(os.path.join('/var/uploads', f.filename))",
                "        zf.extractall('/var/uploads')",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(bad), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "UPLOAD-UNSANITIZED-FILENAME",
        "UPLOAD-CLIENT-MIME-TRUST",
        "UPLOAD-UNSAFE-ARCHIVE-EXTRACT",
        "UPLOAD-NO-EXT-ALLOWLIST",
        "UPLOAD-NO-SIZE-LIMIT",
    }.issubset(ids)

    good = tmp_path / "upload_safe.py"
    good.write_text(
        "\n".join(
            [
                "MAX_CONTENT_LENGTH = 5_000_000",
                "ALLOWED_EXT = {'.png', '.jpg'}",
                "def upload_avatar(f):",
                "    if Path(f.filename).suffix.lower() not in ALLOWED_EXT: raise ValueError()",
                "    if filetype.guess(f.read()) is None: raise ValueError()",
                "    name = f'{uuid4().hex}.png'",
                "    return os.path.join('/safe', secure_filename(name))",
            ]
        ),
        encoding="utf-8",
    )
    proc2 = subprocess.run([sys.executable, str(SCRIPT), "--input", str(good), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc2.returncode == 0
    assert json.loads(proc2.stdout)["findings"] == []
