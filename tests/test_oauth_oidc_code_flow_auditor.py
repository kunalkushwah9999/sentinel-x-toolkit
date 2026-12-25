from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "oauth_oidc_code_flow_auditor.py"


def test_detects_oauth_flaws_and_clean_flow(tmp_path: Path) -> None:
    bad = tmp_path / "oauth_bad.js"
    bad.write_text(
        "\n".join(
            [
                "const authUrl = { response_type: 'token' };",
                "app.get('/callback', (req) => {",
                "  const tok = req.query.access_token;",
                "  const id = jwt.decode(id_token);",
                "  console.log('got access_token', tok);",
                "  return id;",
                "});",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(bad), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "OAUTH-IMPLICIT-FLOW",
        "OAUTH-TOKEN-IN-QUERY",
        "OAUTH-UNVERIFIED-ID-TOKEN",
        "OAUTH-TOKEN-LOGGED",
        "OAUTH-MISSING-STATE-CSRF",
        "OAUTH-MISSING-PKCE",
        "OIDC-MISSING-NONCE",
    }.issubset(ids)

    good = tmp_path / "oauth_ok.py"
    good.write_text(
        "\n".join(
            [
                "def oauth_callback(request, session):",
                "    assert_eq = hmac.compare_digest(request.args['state'], session['oauth_state'])",
                "    payload = verify_jwks(id_token, expected_nonce=session['nonce'], verifier=code_verifier)",
                "    return payload",
            ]
        ),
        encoding="utf-8",
    )
    proc2 = subprocess.run([sys.executable, str(SCRIPT), "--input", str(good), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc2.returncode == 0
    assert json.loads(proc2.stdout)["findings"] == []


def test_missing_input_exits_2(tmp_path: Path) -> None:
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path / "nope.py")], capture_output=True, text=True)
    assert proc.returncode == 2
