"""Tests for scripts/10_intel_cwe_risk/kev_catalog_matcher.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("kev_catalog_matcher", ROOT / "scripts/10_intel_cwe_risk/kev_catalog_matcher.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_kev_matcher_csv_and_overdue_flag(tmp_path: Path) -> None:
    cves = tmp_path / "cves.csv"
    cves.write_text("cve,asset\nCVE-2025-1111,web-1\nCVE-2025-9999,web-2\nBAD-ID,web-3\n", encoding="utf-8")
    kev = tmp_path / "kev.json"
    kev.write_text(
        json.dumps(
            {
                "catalogVersion": "2026.12.01",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2025-1111",
                        "vendorProject": "Acme",
                        "product": "Edge",
                        "vulnerabilityName": "Auth bypass",
                        "dateAdded": "2025-01-01",
                        "dueDate": "2025-02-01",
                        "knownRansomwareCampaignUse": "Known",
                        "requiredAction": "Upgrade immediately",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "match.json"
    rc = MOD.main(
        ["--cves", str(cves), "--kev", str(kev), "--as-of", "2026-12-25", "--format", "json", "--output", str(out), "--fail-on-findings"]
    )
    assert rc == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["metadata"]["match_count"] == 1
    assert data["metadata"]["overdue_count"] == 1
    assert data["metadata"]["ransomware_linked_count"] == 1
    assert data["metadata"]["invalid_cves"] == 1
