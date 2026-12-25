from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/08_source_deps_secrets/license_compliance_scanner.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_classifies_allowed_denied_unknown_and_review_licenses(tmp_path: Path) -> None:
    inv = [
        {"name": "ok-pkg", "version": "1.0", "license": "MIT"},
        {"name": "gpl-pkg", "version": "2.0", "license": "GPL-3.0-only"},
        {"name": "mystery", "version": "0.1", "license": ""},
        {"name": "custom", "version": "1.2", "license": "Custom-Commercial-1.0"},
    ]
    p = tmp_path / "lic.json"
    p.write_text(json.dumps(inv), encoding="utf-8")
    res = _run("--input", str(p), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    data = json.loads(res.stdout)
    assert data["metadata"]["allowed"] == 1
    assert data["metadata"]["denied"] == 1
    assert data["metadata"]["unknown"] == 1
    assert data["metadata"]["review"] == 1
    assert {f["rule_id"] for f in data["findings"]} == {"LIC-DENIED", "LIC-UNKNOWN", "LIC-NEEDS-REVIEW"}
