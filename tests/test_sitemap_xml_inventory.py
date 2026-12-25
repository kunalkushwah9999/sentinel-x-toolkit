"""Tests for scripts/01_passive_recon/sitemap_xml_inventory.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("sitemap_xml_inventory", ROOT / "scripts/01_passive_recon/sitemap_xml_inventory.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_sitemap_urlset_and_xxe_block(tmp_path: Path) -> None:
    pytest.importorskip("defusedxml")
    sm = tmp_path / "sitemap.xml"
    sm.write_text(
        """<?xml version="1.0"?>
        <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
          <url><loc>https://app.example.test/</loc></url>
          <url><loc>https://app.example.test/</loc></url>
          <url><loc>http://app.example.test/old</loc></url>
          <url><loc>https://ext.example.net/page</loc></url>
        </urlset>""",
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    rc = MOD.main(["--input", str(sm), "--own-host", "app.example.test", "--format", "json", "--output", str(out)])
    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["metadata"]["unique_urls"] == 3
    assert data["metadata"]["duplicates_removed"] == 1
    rules = {f["rule_id"] for f in data["findings"]}
    assert "SITEMAP-HTTP-URL" in rules
    assert "SITEMAP-EXTERNAL-HOST" in rules

    evil = tmp_path / "evil.xml"
    evil.write_text('<!DOCTYPE foo [<!ENTITY x "1">]><urlset><url><loc>&x;</loc></url></urlset>', encoding="utf-8")
    assert MOD.main(["--input", str(evil)]) == 2
