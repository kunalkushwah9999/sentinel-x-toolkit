#!/usr/bin/env python3
"""Audit Set-Cookie headers for security attributes and prefix compliance.

Supports offline file input (`--input`, raw header lines or JSON list) and
optional single read-only request via `--url` + `--scope` + `--confirm-authorized`.

Usage example:
    python3 scripts/05_auth_session/cookie_security_auditor.py --input cookies.txt --format json

Limitations & false-positive notes:
- Non-session preference cookies (e.g., UI theme) do not always need `HttpOnly`.
- Cookie values are masked in reports and never written verbatim.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
import urllib.error
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_RUNTIME_ERROR,
    EXIT_SCOPE_VIOLATION,
    Finding,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)
from sentinelx_core.http_safe import safe_fetch
from sentinelx_core.scope import ScopeConfig, ScopeConfigError, ScopeViolation

TOOL_NAME = "cookie_security_auditor"
TOOL_VERSION = "0.1.0"

SESSION_NAME_RE = re.compile(r"(sess|sid|auth|token|jwt|phpsessid|jsessionid|aspsession|csrf|xsrf|login)", re.IGNORECASE)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def parse_set_cookie(line: str) -> dict[str, object]:
    raw = line.strip()
    if raw.lower().startswith("set-cookie:"):
        raw = raw.split(":", 1)[1].strip()
    parts = [p.strip() for p in raw.split(";") if p.strip()]
    if not parts or "=" not in parts[0]:
        raise ValueError(f"Malformed Set-Cookie header: {line!r}")
    name, value = parts[0].split("=", 1)
    attrs: dict[str, str | bool] = {}
    for attr in parts[1:]:
        if "=" in attr:
            k, v = attr.split("=", 1)
            attrs[k.strip().lower()] = v.strip()
        else:
            attrs[attr.strip().lower()] = True
    return {"name": name.strip(), "value_len": len(value.strip()), "entropy": round(_shannon_entropy(value.strip()), 2), "attrs": attrs}


def load_cookie_lines(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    stripped = text.strip()
    if stripped.startswith("["):
        data = json.loads(stripped)
        if not isinstance(data, list):
            raise ValueError("JSON cookie input must be a list of Set-Cookie strings.")
        return [str(x) for x in data]
    lines: list[str] = []
    for line in text.splitlines():
        item = line.strip()
        if not item or item.startswith("#"):
            continue
        lines.append(item)
    return lines


def audit_cookies(cookie_lines: list[str], target: str, *, mode: str = "passive-offline") -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    parsed_summary: list[dict[str, object]] = []

    for raw in cookie_lines:
        cookie = parse_set_cookie(raw)
        name = str(cookie["name"])
        attrs = cookie["attrs"]
        assert isinstance(attrs, dict)
        is_session_like = bool(SESSION_NAME_RE.search(name))
        is_csrf_like = "csrf" in name.lower() or "xsrf" in name.lower()
        val_len = int(cookie["value_len"])
        entropy = float(cookie["entropy"])
        cookie_target = f"{target} [cookie:{name}]"

        has_secure = attrs.get("secure") is True
        has_httponly = attrs.get("httponly") is True
        samesite = str(attrs.get("samesite", "")).lower()
        domain = str(attrs.get("domain", "")) if "domain" in attrs else None
        path = str(attrs.get("path", "")) if "path" in attrs else None
        max_age_raw = attrs.get("max-age")

        parsed_summary.append(
            {
                "name": name,
                "session_like": is_session_like,
                "value_length": val_len,
                "entropy_bits_per_char": entropy,
                "secure": has_secure,
                "httponly": has_httponly,
                "samesite": samesite or None,
                "domain": domain,
                "path": path,
            }
        )

        if not has_secure:
            findings.append(
                Finding(
                    rule_id="COOKIE-MISSING-SECURE",
                    title=f"Cookie '{name}' lacks Secure attribute",
                    severity="high" if is_session_like else "low",
                    status="verified",
                    target=cookie_target,
                    description="Without `Secure`, browsers may transmit the cookie over plaintext HTTP.",
                    remediation="Add the `Secure` attribute and serve endpoints over HTTPS only.",
                    cwe="CWE-614",
                    confidence="high",
                    false_positive_notes="Local HTTP development servers cannot set Secure cookies reliably.",
                )
            )

        if not has_httponly and not is_csrf_like:
            findings.append(
                Finding(
                    rule_id="COOKIE-MISSING-HTTPONLY",
                    title=f"Cookie '{name}' lacks HttpOnly attribute",
                    severity="medium" if is_session_like else "info",
                    status="potential",
                    target=cookie_target,
                    description="Cookies without `HttpOnly` are readable by client-side JavaScript (`document.cookie`).",
                    remediation="Add `HttpOnly` for session and authentication cookies.",
                    cwe="CWE-1004",
                    confidence="high" if is_session_like else "low",
                    false_positive_notes="Double-submit CSRF tokens and frontend UI preference cookies intentionally omit HttpOnly.",
                )
            )

        if not samesite:
            findings.append(
                Finding(
                    rule_id="COOKIE-MISSING-SAMESITE",
                    title=f"Cookie '{name}' lacks explicit SameSite attribute",
                    severity="medium" if is_session_like else "low",
                    status="potential",
                    target=cookie_target,
                    description="Explicit SameSite prevents browser-dependent default behavior and reduces CSRF risk.",
                    remediation="Set `SameSite=Lax` (or `Strict` for sensitive admin sessions).",
                    cwe="CWE-352",
                    confidence="high",
                )
            )
        elif samesite == "none" and not has_secure:
            findings.append(
                Finding(
                    rule_id="COOKIE-SAMESITE-NONE-INSECURE",
                    title=f"Cookie '{name}' uses SameSite=None without Secure",
                    severity="high",
                    status="verified",
                    target=cookie_target,
                    description="Browsers reject `SameSite=None` cookies unless `Secure` is also set.",
                    remediation="Add `Secure` or switch to `SameSite=Lax`/`Strict`.",
                    cwe="CWE-614",
                    confidence="high",
                )
            )

        if name.startswith("__Host-"):
            if not has_secure or domain is not None or path != "/":
                findings.append(
                    Finding(
                        rule_id="COOKIE-HOST-PREFIX-VIOLATION",
                        title=f"Cookie '{name}' violates __Host- prefix requirements",
                        severity="medium",
                        status="verified",
                        target=cookie_target,
                        description="__Host- cookies must specify `Secure`, omit `Domain`, and set `Path=/`.",
                        remediation="Fix cookie attributes to conform to RFC 6265bis __Host- rules.",
                        cwe="CWE-565",
                        confidence="high",
                    )
                )
        elif name.startswith("__Secure-") and not has_secure:
            findings.append(
                Finding(
                    rule_id="COOKIE-SECURE-PREFIX-VIOLATION",
                    title=f"Cookie '{name}' violates __Secure- prefix requirement",
                    severity="medium",
                    status="verified",
                    target=cookie_target,
                    description="__Secure- cookies must include the `Secure` attribute.",
                    remediation="Add `Secure` to the cookie.",
                    cwe="CWE-614",
                    confidence="high",
                )
            )

        if domain and domain.startswith(".") and is_session_like:
            findings.append(
                Finding(
                    rule_id="COOKIE-BROAD-DOMAIN",
                    title=f"Session-like cookie '{name}' scoped broadly to '{domain}'",
                    severity="low",
                    status="potential",
                    target=cookie_target,
                    description="Sharing session cookies across subdomains widens exposure if any subdomain is compromised.",
                    remediation="Omit `Domain` so the cookie stays host-only, unless cross-subdomain SSO is required.",
                    cwe="CWE-16",
                    confidence="medium",
                )
            )

        if is_session_like and not is_csrf_like and max_age_raw is not None:
            try:
                max_age = int(str(max_age_raw))
                if max_age > 30 * 86400:
                    findings.append(
                        Finding(
                            rule_id="COOKIE-LONG-LIFETIME",
                            title=f"Session-like cookie '{name}' has long Max-Age ({max_age}s)",
                            severity="low",
                            status="potential",
                            target=cookie_target,
                            description="Long-lived session cookies extend the window for stolen-token reuse.",
                            remediation="Shorten session lifetimes and use idle/absolute timeouts.",
                            cwe="CWE-613",
                            confidence="medium",
                            false_positive_notes="Remember-me tokens may intentionally use longer TTLs with rotation.",
                        )
                    )
            except ValueError:
                pass

        if is_session_like and not is_csrf_like and 0 < val_len < 16:
            findings.append(
                Finding(
                    rule_id="COOKIE-SHORT-VALUE",
                    title=f"Session-like cookie '{name}' has short value length ({val_len} chars)",
                    severity="medium",
                    status="potential",
                    target=cookie_target,
                    description="Short session identifiers may provide insufficient entropy (OWASP recommends >=128 bits).",
                    remediation="Generate opaque session IDs using a CSPRNG with at least 128 bits of entropy.",
                    cwe="CWE-330",
                    confidence="medium",
                    evidence={"value_length": val_len, "entropy_bits_per_char": entropy},
                    false_positive_notes="Cookie name heuristic may match non-session flags (e.g., `auth_mode=sso`).",
                )
            )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode=mode,
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"cookies_audited": len(parsed_summary), "cookies": parsed_summary},
        limitations=[
            "Entropy heuristics on a single cookie value cannot prove cryptographic randomness.",
            "Raw cookie values are intentionally redacted from output.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Set-Cookie headers for security attributes.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--input", help="File with Set-Cookie lines or JSON array of strings.")
    group.add_argument("--url", help="Authorized scoped URL to inspect Set-Cookie headers.")
    add_common_args(parser, network=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    try:
        if args.input:
            path = Path(args.input)
            if not path.is_file():
                logger.error("Input file not found: %s", path)
                return EXIT_INPUT_ERROR
            lines = load_cookie_lines(path)
            report = audit_cookies(lines, str(path), mode="passive-offline")
        else:
            if not args.scope:
                logger.error("--scope is required when using --url.")
                return EXIT_SCOPE_VIOLATION
            scope = ScopeConfig.from_file(args.scope)
            resp = safe_fetch(
                args.url,
                scope=scope,
                category="cookie_audit",
                authorized=args.confirm_authorized,
                method="GET",
                timeout=args.timeout,
            )
            lines = resp.header_values("Set-Cookie")
            report = audit_cookies(lines, resp.url, mode="active-scoped")
            report.metadata["http_status"] = resp.status

        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except ScopeViolation as exc:
        logger.error("Scope violation: %s", exc)
        return EXIT_SCOPE_VIOLATION
    except (ScopeConfigError, ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except (OSError, urllib.error.URLError) as exc:
        logger.error("Runtime error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
