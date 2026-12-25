from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "rate_limit_auth_route_auditor.py"


def test_flags_unprotected_auth_routes_and_skips_limited(tmp_path: Path) -> None:
    bad = tmp_path / "auth_routes.py"
    bad.write_text(
        "\n".join(
            [
                "@app.post('/api/v1/login')",
                "def login(): pass",
                "@app.post('/api/v1/otp/verify')",
                "def otp(): pass",
                "@app.post('/api/v1/coupon/redeem')",
                "def redeem(): pass",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(bad), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    findings = json.loads(proc.stdout)["findings"]
    assert len(findings) == 3

    good = tmp_path / "auth_limited.py"
    good.write_text("@app.post('/login')\n@limiter.limit('5/minute')\ndef login(): pass\n", encoding="utf-8")
    proc2 = subprocess.run([sys.executable, str(SCRIPT), "--input", str(good), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc2.returncode == 0
    assert json.loads(proc2.stdout)["findings"] == []
