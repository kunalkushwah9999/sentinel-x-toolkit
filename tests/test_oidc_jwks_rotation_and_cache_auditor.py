from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "oidc_jwks_rotation_and_cache_auditor.py"


def test_detects_jwks_cache_skew_tls_and_claim_gaps(tmp_path: Path) -> None:
    f = tmp_path / "jwks.js"
    f.write_text("jwksClient({ jwksUri: u, cache: false, rateLimit: false, clockTolerance: 900, rejectUnauthorized: false });\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(f), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {
        "JWKS-CACHE-DISABLED",
        "JWKS-RATELIMIT-DISABLED",
        "JWKS-EXCESSIVE-CLOCK-SKEW",
        "JWKS-TLS-VERIFY-OFF",
        "JWKS-MISSING-ISS-AUD-PIN",
    }.issubset(ids)
