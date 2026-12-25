"""Tests for scripts/01_passive_recon/robots_txt_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("robots_txt_auditor", ROOT / "scripts/01_passive_recon/robots_txt_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_robots_flags_sensitive_paths_sitemaps_and_malformed(tmp_path: Path) -> None:
    rf = tmp_path / "robots.txt"
    rf.write_text(
        "\n".join(
            [
                "Disallow: /orphan",
                "User-agent: *",
                "Disallow: /admin/panel",
                "Disallow: /.git/",
                "Disallow: /public-search",
                "Sitemap: http://app.example.test/sitemap.xml",
                "Sitemap: https://other.example.net/sitemap.xml",
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    rc = MOD.main(["--input", str(rf), "--own-host", "app.example.test", "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    rules = {f["rule_id"] for f in data["findings"]}
    assert "ROBOTS-SENSITIVE-PATH-HINT" in rules
    assert "ROBOTS-INSECURE-SITEMAP" in rules
    assert "ROBOTS-EXTERNAL-SITEMAP" in rules
    assert "ROBOTS-MALFORMED-DIRECTIVE" in rules
    assert "/public-search" not in data["metadata"]["sensitive_path_hints"]


def test_robots_url_requires_scope() -> None:
    assert MOD.main(["--url", "https://app.example.test/robots.txt"]) == 3
