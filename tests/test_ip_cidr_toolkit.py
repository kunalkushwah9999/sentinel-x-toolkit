from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/11_utilities/ip_cidr_toolkit.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_collapses_subtracts_intersects_and_checks_ips() -> None:
    res = _run(
        "--include", "203.0.113.0/25", "203.0.113.128/25",
        "--exclude", "203.0.113.0/25",
        "--intersect", "203.0.113.192/26",
        "--check", "203.0.113.200", "203.0.113.10",
        "--format", "json", "--fail-on-findings",
    )
    assert res.returncode == 1
    data = json.loads(res.stdout)
    assert data["metadata"]["effective_cidrs"] == ["203.0.113.128/25"]
    assert data["metadata"]["intersections"] == ["203.0.113.192/26"]
    assert data["metadata"]["total_ipv4_addresses"] == 128
    checks = {c["ip"]: c["in_effective_scope"] for c in data["metadata"]["checks"]}
    assert checks["203.0.113.200"] is True
    assert checks["203.0.113.10"] is False
