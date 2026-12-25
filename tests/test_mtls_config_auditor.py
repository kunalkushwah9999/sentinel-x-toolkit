from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/03_network_tls/mtls_config_auditor.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_nginx_apache_and_envoy_mtls_gaps(tmp_path: Path) -> None:
    (tmp_path / "ngx.conf").write_text(
        "ssl_verify_client optional;\nproxy_set_header X-Client-DN $ssl_client_s_dn;\n",
        encoding="utf-8",
    )
    (tmp_path / "envoy.yaml").write_text("require_client_certificate: false\n", encoding="utf-8")
    (tmp_path / "apache.conf").write_text("SSLVerifyClient optional_no_ca\n", encoding="utf-8")

    res = _run("--input", str(tmp_path), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {
        "MTLS-NGX-OPTIONAL-UNCHECKED",
        "MTLS-MISSING-CLIENT-CA",
        "MTLS-DN-HEADER-UNCHECKED",
        "MTLS-ENVOY-NOT-REQUIRED",
        "MTLS-APACHE-NO-CA",
    } <= rules
