"""Tests for scripts/08_source_deps_secrets/secret_pattern_scanner.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("secret_pattern_scanner", ROOT / "scripts/08_source_deps_secrets/secret_pattern_scanner.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_secret_scanner_redacts_and_ignores_placeholders(tmp_path: Path) -> None:
    # Construct synthetic test strings dynamically so fixtures aren't literal secrets.
    fake_aws = "AKIA" + "1234ABCD5678EFGH"
    fake_gh = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6"
    fake_ignored = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4"

    sample = tmp_path / "config.py"
    sample.write_text(
        "\n".join(
            [
                f'AWS_ID = "{fake_aws}"',
                f'GH = "{fake_gh}"',
                f'GH_SKIP = "{fake_ignored}"  # sentinelx: ignore-secret',
                'API_KEY = "example_placeholder_value_123456"',
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    rc = MOD.main(["--input", str(tmp_path), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    raw = out.read_text(encoding="utf-8")
    assert fake_aws not in raw
    assert fake_gh not in raw
    assert fake_ignored not in raw
    findings = json.loads(raw)["findings"]
    rules = [f["rule_id"] for f in findings]
    assert rules == ["SEC-AWS-ACCESS-KEY", "SEC-GITHUB-TOKEN"]
