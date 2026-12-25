from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/08_source_deps_secrets/tls_verify_disabled_scanner.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_detects_multilang_disabled_tls_and_skips_strings_comments(tmp_path: Path) -> None:
    (tmp_path / "client.py").write_text(
        "\n".join([
            "import ssl, requests",
            "msg = 'verify=False in a string must not trigger AST'",
            "requests.get('https://api.example.test', verify=False)",
            "ctx = ssl._create_unverified_context()",
            "ctx.verify_mode = ssl.CERT_NONE",
            "ctx.check_hostname = False",
        ]),
        encoding="utf-8",
    )
    (tmp_path / "client.js").write_text(
        "// rejectUnauthorized: false\nprocess.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\nconst a = { rejectUnauthorized: false };\n",
        encoding="utf-8",
    )
    (tmp_path / "client.go").write_text("cfg := &tls.Config{InsecureSkipVerify: true}\n", encoding="utf-8")
    (tmp_path / "client.php").write_text("curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);\ncurl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);\n", encoding="utf-8")
    (tmp_path / "client.rb").write_text("http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n", encoding="utf-8")
    (tmp_path / "Client.java").write_text("conn.setHostnameVerifier(NoopHostnameVerifier.INSTANCE);\n", encoding="utf-8")
    (tmp_path / "fetch.sh").write_text("curl -k https://internal.example.test\n", encoding="utf-8")

    res = _run("--input", str(tmp_path), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    findings = json.loads(res.stdout)["findings"]
    assert not any(":2" in f["target"] and "client.py" in f["target"] for f in findings)
    rules = {f["rule_id"] for f in findings}
    assert {
        "TLS-PY-VERIFY-FALSE",
        "TLS-PY-UNVERIFIED-CONTEXT",
        "TLS-PY-CERT-NONE",
        "TLS-PY-CHECK-HOSTNAME-FALSE",
        "TLS-NODE-ENV-DISABLE",
        "TLS-NODE-REJECT-UNAUTH-FALSE",
        "TLS-GO-INSECURE-SKIP-VERIFY",
        "TLS-PHP-CURL-VERIFYPEER",
        "TLS-PHP-CURL-VERIFYHOST",
        "TLS-RUBY-VERIFY-NONE",
        "TLS-JAVA-NOOP-VERIFIER",
        "TLS-CURL-INSECURE-FLAG",
    } <= rules
