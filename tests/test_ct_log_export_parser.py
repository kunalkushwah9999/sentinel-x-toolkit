"""Tests for scripts/01_passive_recon/ct_log_export_parser.py."""

from __future__ import annotations

import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("ct_log_export_parser", ROOT / "scripts/01_passive_recon/ct_log_export_parser.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_ct_export_parsing_and_scope(tmp_path: Path) -> None:
    ct = [
        {"common_name": "*.app.example.test", "name_value": "api.app.example.test\nweb.app.example.test", "not_after": "2027-06-01T00:00:00Z"},
        {"common_name": "old.other.example.net", "not_after": "2024-01-01T00:00:00Z"},
    ]
    from sentinelx_core.scope import ScopeConfig

    scope = ScopeConfig.from_dict({"approved_domains": ["app.example.test", "*.app.example.test"]})
    rep = MOD.parse_ct_export(ct, "ct.json", scope=scope, now_utc=datetime(2026, 12, 25, tzinfo=timezone.utc))
    assert rep.metadata["unique_hostnames"] == 4
    assert rep.metadata["wildcard_count"] == 1
    assert rep.metadata["historical_expired_only_count"] == 1
    assert rep.metadata["in_scope_count"] == 3
    assert rep.metadata["out_of_scope_count"] == 1
