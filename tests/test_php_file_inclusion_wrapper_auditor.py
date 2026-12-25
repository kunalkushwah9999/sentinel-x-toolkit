from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "php_file_inclusion_wrapper_auditor.py"


def test_detects_php_lfi_rfi_and_wrapper_flags(tmp_path: Path) -> None:
    (tmp_path / "lfi.php").write_text("<?php include($_GET['page']); echo file_get_contents($_POST['f']); ?>\n", encoding="utf-8")
    (tmp_path / "php.ini").write_text("allow_url_include = On\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {"PHP-DYNAMIC-INCLUDE", "PHP-UNSAFE-FILE-READ", "PHP-ALLOW-URL-INCLUDE-ON"}.issubset(ids)
