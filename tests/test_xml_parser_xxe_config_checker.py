"""Tests for scripts/08_source_deps_secrets/xml_parser_xxe_config_checker.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("xml_parser_xxe_config_checker", ROOT / "scripts/08_source_deps_secrets/xml_parser_xxe_config_checker.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_xml_xxe_checker_handles_aliases_and_defusedxml(tmp_path: Path) -> None:
    src = tmp_path / "xml_app.py"
    src.write_text(
        "\n".join(
            [
                "import xml.etree.ElementTree as ET",
                "from defusedxml import ElementTree as SafeET",
                "from lxml import etree",
                "ET.fromstring('<a/>')",
                "SafeET.fromstring('<a/>')",
                "p = etree.XMLParser(resolve_entities=True)",
                "etree.fromstring('<a/>')",
                "ET.parse('x.xml')  # sentinelx: ignore-xxe",
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "xml.json"
    rc = MOD.main(["--input", str(src), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = [f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]]
    assert rules.count("XML-STDLIB-UNSAFE-PARSER") == 1
    assert rules.count("XML-LXML-RESOLVE-ENTITIES") == 1
    assert rules.count("XML-LXML-DEFAULT-PARSER") == 1
