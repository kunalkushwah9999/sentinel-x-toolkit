from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/10_intel_cwe_risk/cwe_xml_catalog_parser.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_parses_cwe_xml_and_blocks_xxe_dtd(tmp_path: Path) -> None:
    xml_f = tmp_path / "cwe.xml"
    xml_f.write_text(
        '<?xml version="1.0"?>'
        '<Weakness_Catalog Version="4.15">'
        '<Weaknesses>'
        '<Weakness ID="79" Name="XSS" Abstraction="Base" Status="Stable">'
        '<Description>Improper neutralization of input.</Description>'
        '<Likelihood_Of_Exploit>High</Likelihood_Of_Exploit>'
        '<Related_Attack_Patterns><Related_Attack_Pattern CAPEC_ID="63"/></Related_Attack_Patterns>'
        '</Weakness>'
        '</Weaknesses></Weakness_Catalog>',
        encoding="utf-8",
    )
    res = _run("--input", str(xml_f), "--cwe", "CWE-79", "--format", "json")
    assert res.returncode == 0
    idx = json.loads(res.stdout)["metadata"]["cwe_index"]
    assert idx["CWE-79"]["capec_ids"] == ["CAPEC-63"]

    xxe = tmp_path / "xxe.xml"
    xxe.write_text('<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Weakness_Catalog/>', encoding="utf-8")
    assert _run("--input", str(xxe)).returncode != 0
