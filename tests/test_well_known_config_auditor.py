from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/02_http_web/well_known_config_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_audits_all_well_known_artifacts(tmp_path: Path) -> None:
    (tmp_path / "security.txt").write_text("Canonical: http://app.example.test/.well-known/security.txt\nExpires: 2020-01-01T00:00:00Z\n", encoding="utf-8")
    (tmp_path / "assetlinks.json").write_text(json.dumps([{"target": {"namespace": "android_app", "sha256_cert_fingerprints": ["BADFP"]}}]), encoding="utf-8")
    (tmp_path / "apple-app-site-association").write_text(json.dumps({"applinks": {"details": [{"paths": ["*"]}]}}), encoding="utf-8")
    (tmp_path / "openid-configuration").write_text(json.dumps({"issuer": "http://idp.example.test", "id_token_signing_alg_values_supported": ["RS256", "none"]}), encoding="utf-8")
    (tmp_path / "backup.env").write_text("FOO=bar\n", encoding="utf-8")

    res = _run("--input", str(tmp_path), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "WK-SECTXT-NO-CONTACT",
        "WK-SECTXT-EXPIRED",
        "WK-SECTXT-HTTP-CANONICAL",
        "WK-ASSETLINKS-BAD-FP",
        "WK-AASA-WILDCARD-PATH",
        "WK-OIDC-HTTP-ENDPOINT",
        "WK-OIDC-NO-PKCE-S256",
        "WK-OIDC-ALG-NONE",
        "WK-SUSPICIOUS-FILE",
    } <= rules
