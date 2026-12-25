"""Tests for scripts/03_network_tls/nmap_xml_defensive_parser.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("nmap_xml_defensive_parser", ROOT / "scripts/03_network_tls/nmap_xml_defensive_parser.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_nmap_xml_parser_and_xxe_safety(tmp_path: Path) -> None:
    pytest.importorskip("defusedxml")
    xml = tmp_path / "scan.xml"
    xml.write_text(
        """<?xml version="1.0"?>
        <nmaprun>
          <host>
            <status state="up"/>
            <address addr="192.0.2.10" addrtype="ipv4"/>
            <hostnames><hostname name="lab.example.test"/></hostnames>
            <ports>
              <port protocol="tcp" portid="6379">
                <state state="open"/>
                <service name="redis" product="Redis" version="7.0.0"/>
              </port>
              <port protocol="tcp" portid="443">
                <state state="closed"/>
              </port>
            </ports>
          </host>
        </nmaprun>""",
        encoding="utf-8",
    )
    out = tmp_path / "nmap.json"
    rc = MOD.main(["--input", str(xml), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["metadata"]["total_open_ports"] == 1
    rules = {f["rule_id"] for f in data["findings"]}
    assert "NMAP-EXPOSED-RISKY-PORT" in rules
    assert "NMAP-SERVICE-VERSION-DISCLOSED" in rules
