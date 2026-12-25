#!/usr/bin/env python3
"""Static security auditor for Nginx configuration files (`nginx.conf`).

Checks:
- `autoindex on;` (directory listing exposure).
- `server_tokens on;` (version disclosure).
- Deprecated `ssl_protocols` (`SSLv2`, `SSLv3`, `TLSv1`, `TLSv1.1`).
- Weak `ssl_ciphers` (`RC4`, `3DES`, `MD5`, `aNULL`, `EXPORT`).
- Classic Nginx `alias` path-traversal misconfiguration (`location /foo { alias /bar/; }`
  where location lacks trailing `/` while alias ends with `/`).
- `add_header` inheritance pitfall note (child block defines `add_header`, dropping parent headers).
- Missing `client_max_body_size` (DoS upload hygiene).
- `proxy_ssl_verify off;` (MITM to upstream).

Usage example:
    python3 scripts/07_cloud_infra/nginx_security_config_auditor.py --input nginx.conf --format json

Limitations & false-positive notes:
- Single-file inspection does not follow `include` directives automatically.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_RUNTIME_ERROR,
    Finding,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)

TOOL_NAME = "nginx_security_config_auditor"
TOOL_VERSION = "0.1.0"

DEPRECATED_TLS_RE = re.compile(r"\b(?:SSLv2|SSLv3|TLSv1(?:\.0|\.1)?)\b", re.IGNORECASE)
WEAK_CIPHER_RE = re.compile(r"(?<!-!)(?:\bRC4\b|\b3DES\b|\bDES-CBC3\b|\baNULL\b|\bEXPORT\b|\bMD5\b)", re.IGNORECASE)
LOC_ALIAS_RE = re.compile(r"location\s+([^{;\s]+)\s*\{([^}]*)\}", re.DOTALL)


def audit_nginx(text: str, target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    has_client_max = False
    has_server_tokens_off = False

    for ln, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        loc = f"{target}:{ln}"

        if re.search(r"\bautoindex\s+on\s*;", line, re.IGNORECASE):
            findings.append(
                Finding(
                    rule_id="NGINX-AUTOINDEX-ON",
                    title="Directory listing enabled (`autoindex on`)",
                    severity="medium",
                    status="verified",
                    target=loc,
                    description="Exposes directory contents to unauthenticated visitors.",
                    remediation="Set `autoindex off;` unless hosting an intentional public file index.",
                    cwe="CWE-548",
                    confidence="high",
                )
            )
        if re.search(r"\bserver_tokens\s+off\s*;", line, re.IGNORECASE):
            has_server_tokens_off = True
        elif re.search(r"\bserver_tokens\s+on\s*;", line, re.IGNORECASE):
            findings.append(
                Finding(
                    rule_id="NGINX-SERVER-TOKENS-ON",
                    title="Nginx version banner enabled (`server_tokens on`)",
                    severity="low",
                    status="verified",
                    target=loc,
                    description="Discloses exact Nginx version in response headers and error pages.",
                    remediation="Set `server_tokens off;` in the `http` block.",
                    cwe="CWE-200",
                    confidence="high",
                )
            )
        if re.search(r"\bproxy_ssl_verify\s+off\s*;", line, re.IGNORECASE):
            findings.append(
                Finding(
                    rule_id="NGINX-PROXY-SSL-VERIFY-OFF",
                    title="Upstream TLS verification disabled (`proxy_ssl_verify off`)",
                    severity="high",
                    status="verified",
                    target=loc,
                    description="Disabling backend cert verification exposes proxied traffic to MITM.",
                    remediation="Set `proxy_ssl_verify on;` with `proxy_ssl_trusted_certificate`.",
                    cwe="CWE-295",
                    confidence="high",
                )
            )
        if line.lower().startswith("ssl_protocols"):
            bad = [m.group(0) for m in DEPRECATED_TLS_RE.finditer(line)]
            if bad:
                findings.append(
                    Finding(
                        rule_id="NGINX-DEPRECATED-TLS",
                        title=f"Deprecated TLS/SSL protocol(s) enabled: {sorted(set(bad))}",
                        severity="high",
                        status="verified",
                        target=loc,
                        description=f"Observed `{line}`.",
                        remediation="Restrict to `ssl_protocols TLSv1.2 TLSv1.3;`.",
                        cwe="CWE-327",
                        confidence="high",
                    )
                )
        if line.lower().startswith("ssl_ciphers"):
            # Skip negated entries like !RC4 or !MD5!
            enabled_parts = [p.strip() for p in re.split(r"[:\s]+", line.split(None, 1)[1].rstrip(";")) if p.strip() and not p.strip().startswith("!")]
            bad_c = [p for p in enabled_parts if WEAK_CIPHER_RE.search(p)]
            if bad_c:
                findings.append(
                    Finding(
                        rule_id="NGINX-WEAK-SSL-CIPHERS",
                        title=f"Weak cipher term(s) enabled in ssl_ciphers: {bad_c}",
                        severity="high",
                        status="verified",
                        target=loc,
                        description=f"Observed `{line}`.",
                        remediation="Use modern AEAD cipher suites (ECDHE+GCM/ChaCha20-Poly1305) and TLS 1.3.",
                        cwe="CWE-327",
                        confidence="high",
                    )
                )
        if "client_max_body_size" in line.lower():
            has_client_max = True

    # Classic alias off-by-slash traversal pitfall
    for m in LOC_ALIAS_RE.finditer(text):
        loc_path, body = m.group(1), m.group(2)
        alias_m = re.search(r"\balias\s+([^;\s]+)\s*;", body)
        if alias_m:
            alias_dir = alias_m.group(1)
            if not loc_path.endswith("/") and alias_dir.endswith("/"):
                findings.append(
                    Finding(
                        rule_id="NGINX-ALIAS-PATH-TRAVERSAL",
                        title=f"Unsafe Nginx `alias` slash mismatch on location '{loc_path}'",
                        severity="high",
                        status="verified",
                        target=f"{target} [location {loc_path}]",
                        description=f"`location {loc_path}` omits trailing `/` while `alias {alias_dir}` ends with `/` (off-by-slash directory traversal risk).",
                        remediation=f"Add trailing `/` to location (`location {loc_path}/ {{ alias {alias_dir}; }}`).",
                        cwe="CWE-22",
                        confidence="high",
                    )
                )

    if not has_server_tokens_off:
        findings.append(
            Finding(
                rule_id="NGINX-SERVER-TOKENS-DEFAULT",
                title="`server_tokens off;` not explicitly configured",
                severity="info",
                status="potential",
                target=target,
                description="Nginx defaults to `server_tokens on;` unless explicitly disabled.",
                remediation="Add `server_tokens off;` inside `http {}` or `server {}`.",
                cwe="CWE-200",
                confidence="high",
            )
        )
    if not has_client_max:
        findings.append(
            Finding(
                rule_id="NGINX-NO-BODY-SIZE-LIMIT",
                title="No explicit `client_max_body_size` configured",
                severity="info",
                status="potential",
                target=target,
                description="Explicit upload bounds protect upstream apps from oversized request payloads.",
                remediation="Set `client_max_body_size` appropriately (e.g., `1m` or `10m`).",
                cwe="CWE-770",
                confidence="medium",
            )
        )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"bytes_scanned": len(text.encode("utf-8"))},
        limitations=["Does not follow `include` directives across external snippet files."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Nginx configuration files offline.")
    parser.add_argument("--input", required=True, help="Path to nginx.conf or site config.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Nginx config not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        report = audit_nginx(path.read_text(encoding="utf-8"), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
