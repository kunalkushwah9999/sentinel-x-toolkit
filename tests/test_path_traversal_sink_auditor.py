from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/08_source_deps_secrets/path_traversal_sink_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_unvalidated_web_sinks_and_allows_relative_to_guard(tmp_path: Path) -> None:
    app = tmp_path / "views.py"
    app.write_text(
        "\n".join([
            "import os",
            "from pathlib import Path",
            "BASE = Path('/var/data')",
            "@app.route('/download')",
            "def download(request):",
            "    name = request.args.get('file')",
            "    full = os.path.join('/var/data', name)",
            "    return send_file(full)",
            "@app.route('/safe')",
            "def safe_download(request):",
            "    name = request.args.get('file')",
            "    target = (BASE / name).resolve()",
            "    if not target.is_relative_to(BASE):",
            "        raise ValueError('blocked')",
            "    return send_file(target)",
            "def read_fixed():",
            "    return open('config.json').read()",
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(app), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    findings = json.loads(res.stdout)["findings"]
    targets = {f["target"] for f in findings}
    assert any(":7" in t for t in targets)
    assert any(":8" in t for t in targets)
    assert not any(":15" in t for t in targets)
    assert not any(":17" in t for t in targets)
