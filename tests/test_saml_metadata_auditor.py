"""Tests for scripts/05_auth_session/saml_metadata_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("saml_metadata_auditor", ROOT / "scripts/05_auth_session/saml_metadata_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_saml_metadata_flags_risks_and_blocks_xxe() -> None:
    pytest.importorskip("defusedxml")
    xml = """<?xml version="1.0"?>
    <EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"
                      xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
                      entityID="https://sp.example.test"
                      validUntil="2024-01-01T00:00:00Z">
      <SPSSODescriptor WantAssertionsSigned="false" AuthnRequestsSigned="false">
        <AssertionConsumerService Binding="HTTP-POST" Location="http://sp.example.test/acs" index="0"/>
      </SPSSODescriptor>
      <ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>
    </EntityDescriptor>
    """
    rep = MOD.audit_saml_xml(xml, "meta.xml", now_utc=datetime(2026, 12, 25, tzinfo=timezone.utc))
    rules = {f.rule_id for f in rep.findings}
    assert "SAML-METADATA-EXPIRED" in rules
    assert "SAML-SP-UNSIGNED-ASSERTIONS" in rules
    assert "SAML-HTTP-ENDPOINT" in rules
    assert "SAML-WEAK-ALGORITHM" in rules


def test_saml_rejects_dtd_xxe_payload(tmp_path: Path) -> None:
    pytest.importorskip("defusedxml")
    evil = tmp_path / "xxe.xml"
    evil.write_text('<!DOCTYPE foo [<!ENTITY xxe "boom">]><EntityDescriptor entityID="&xxe;"/>', encoding="utf-8")
    assert MOD.main(["--input", str(evil)]) == 2
