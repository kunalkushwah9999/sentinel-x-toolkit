"""Tests for scripts/07_cloud_infra/nginx_security_config_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("nginx_security_config_auditor", ROOT / "scripts/07_cloud_infra/nginx_security_config_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_nginx_auditor_flags_risks_and_ignores_negated_ciphers(tmp_path: Path) -> None:
    conf = tmp_path / "nginx.conf"
    conf.write_text(
        """
server {
  autoindex on;
  server_tokens on;
  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
  ssl_ciphers HIGH:!aNULL:!MD5:RC4;
  proxy_ssl_verify off;
  location /static {
    alias /var/www/static/;
  }
}
""",
        encoding="utf-8",
    )
    out = tmp_path / "ng.json"
    rc = MOD.main(["--input", str(conf), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    findings = json.loads(out.read_text(encoding="utf-8"))["findings"]
    rules = {f["rule_id"] for f in findings}
    assert "NGINX-AUTOINDEX-ON" in rules
    assert "NGINX-SERVER-TOKENS-ON" in rules
    assert "NGINX-DEPRECATED-TLS" in rules
    assert "NGINX-PROXY-SSL-VERIFY-OFF" in rules
    assert "NGINX-ALIAS-PATH-TRAVERSAL" in rules
    cipher_f = [f for f in findings if f["rule_id"] == "NGINX-WEAK-SSL-CIPHERS"]
    assert len(cipher_f) == 1
    assert "RC4" in cipher_f[0]["title"]
    assert "!MD5" not in cipher_f[0]["title"]
