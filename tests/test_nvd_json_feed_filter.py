"""Tests for scripts/10_intel_cwe_risk/nvd_json_feed_filter.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("nvd_json_feed_filter", ROOT / "scripts/10_intel_cwe_risk/nvd_json_feed_filter.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_nvd_feed_filtering(tmp_path: Path) -> None:
    feed = tmp_path / "nvd.json"
    feed.write_text(
        json.dumps(
            {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2026-0001",
                            "published": "2026-05-10T00:00:00.000",
                            "descriptions": [{"lang": "en", "value": "SQL injection in demo portal"}],
                            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
                            "weaknesses": [{"description": [{"value": "CWE-89"}]}],
                            "configurations": [{"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:acme:portal:1.0:*:*:*:*:*:*:*"}]}]}],
                        }
                    },
                    {
                        "cve": {
                            "id": "CVE-2026-0002",
                            "published": "2024-01-01T00:00:00.000",
                            "descriptions": [{"lang": "en", "value": "Minor UI issue"}],
                            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 3.1, "baseSeverity": "LOW"}}]},
                            "weaknesses": [{"description": [{"value": "CWE-200"}]}],
                            "configurations": [],
                        }
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "filtered.json"
    rc = MOD.main(
        [
            "--input",
            str(feed),
            "--min-score",
            "7.0",
            "--cwe",
            "CWE-89",
            "--cpe-match",
            "acme:portal",
            "--published-after",
            "2026-01-01",
            "--format",
            "json",
            "--output",
            str(out),
        ]
    )
    assert rc == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["matched_count"] == 1
    assert data["results"][0]["id"] == "CVE-2026-0001"
