from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/13_web_api_elite/lfi_template_include_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_php_node_py_lfi_sinks(tmp_path: Path) -> None:
    (tmp_path / "view.php").write_text("include($_GET['page']);\nreadfile($_POST['f']);\n", encoding="utf-8")
    (tmp_path / "app.js").write_text("res.sendFile(req.query.path);\n", encoding="utf-8")
    (tmp_path / "plug.py").write_text("importlib.import_module(mod_name)\n", encoding="utf-8")

    res = _run("--input", str(tmp_path), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"LFI-PHP-DYNAMIC-INCLUDE", "LFI-PHP-FILE-READ", "LFI-NODE-SENDFILE", "LFI-PY-DYNAMIC-IMPORT"} <= rules
