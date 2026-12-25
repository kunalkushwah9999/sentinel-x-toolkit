from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "saml_assertion_code_auditor.py"


def test_detects_insecure_saml_config_flags(tmp_path: Path) -> None:
    cfg = tmp_path / "saml.json"
    cfg.write_text(
        json.dumps(
            {
                "passport-saml": True,
                "strict": False,
                "wantAssertionsSigned": False,
                "wantMessagesSigned": False,
                "validateInResponseTo": "never",
                "wantAudienceValidation": False,
                "signatureAlgorithm": "sha1",
            }
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(cfg), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "SAML-STRICT-DISABLED",
        "SAML-ASSERTION-UNSIGNED",
        "SAML-RESPONSE-UNSIGNED",
        "SAML-INRESPONSETO-DISABLED",
        "SAML-AUDIENCE-CHECK-OFF",
        "SAML-WEAK-SHA1",
    }.issubset(ids)
