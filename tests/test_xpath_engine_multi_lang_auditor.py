from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "xpath_engine_multi_lang_auditor.py"


def test_detects_dynamic_xpath_across_languages(tmp_path: Path) -> None:
    (tmp_path / "x.py").write_text('tree.xpath(f"//user[@name=\'{u}\']")\n', encoding="utf-8")
    (tmp_path / "X.java").write_text('xpath.evaluate("//u[@id=" + id, doc);\n', encoding="utf-8")
    (tmp_path / "x.php").write_text('<?php $xp->query("//u[@n=$name]"); ?>\n', encoding="utf-8")
    (tmp_path / "X.cs").write_text('doc.SelectNodes($"//u[@id={id}]");\n', encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {"XPATH-PYTHON-DYNAMIC", "XPATH-JAVA-DYNAMIC", "XPATH-PHP-DYNAMIC", "XPATH-DOTNET-DYNAMIC"}.issubset(ids)
