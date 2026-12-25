from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "xxe_xml_parser_multi_lang_auditor.py"


def test_detects_xxe_configs_across_languages(tmp_path: Path) -> None:
    (tmp_path / "Xml.java").write_text("DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\n", encoding="utf-8")
    (tmp_path / "p.py").write_text("p = XMLParser(resolve_entities=True)\n", encoding="utf-8")
    (tmp_path / "x.php").write_text("<?php simplexml_load_string($s, null, LIBXML_NOENT); ?>\n", encoding="utf-8")
    (tmp_path / "x.js").write_text("libxmljs.parseXml(s, { noent: true });\n", encoding="utf-8")
    (tmp_path / "X.cs").write_text("settings.DtdProcessing = DtdProcessing.Parse;\n", encoding="utf-8")

    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "XXE-JAVA-FACTORY-UNHARDENED",
        "XXE-PYTHON-LXML-ENTITIES",
        "XXE-PHP-LIBXML-NOENT",
        "XXE-NODE-LIBXMLJS-NOENT",
        "XXE-DOTNET-DTD-PARSE",
    }.issubset(ids)
