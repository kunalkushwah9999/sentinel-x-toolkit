"""Tests for scripts/01_passive_recon/dns_zone_file_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("dns_zone_file_auditor", ROOT / "scripts/01_passive_recon/dns_zone_file_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_zone_file_audit(tmp_path: Path) -> None:
    zone = tmp_path / "example.zone"
    zone.write_text(
        "\n".join(
            [
                "$ORIGIN example.test.",
                "*.dev 30 IN A 10.0.0.5",
                "docs 300 IN CNAME old-site.github.io.",
                'meta 300 IN TXT "api_key=redacted_example"',
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "zone.json"
    rc = MOD.main(["--input", str(zone), "--format", "json", "--output", str(out)])
    assert rc == 0
    raw = out.read_text(encoding="utf-8")
    assert "redacted_example" not in raw
    rules = {f["rule_id"] for f in json.loads(raw)["findings"]}
    assert "DNS-WILDCARD-RECORD" in rules
    assert "DNS-CLOUD-CNAME-REVIEW" in rules
    assert "DNS-INTERNAL-IP-RECORD" in rules
    assert "DNS-VERY-LOW-TTL" in rules
    assert "DNS-SENSITIVE-TXT-HINT" in rules
    assert "DNS-NO-CAA" in rules
