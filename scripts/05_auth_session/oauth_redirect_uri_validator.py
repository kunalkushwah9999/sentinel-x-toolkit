#!/usr/bin/env python3
"""Validate OAuth/OIDC redirect URI allowlists offline (web & mobile apps).

Checks RFC 6749 / RFC 8252 / RFC 9700:
- Wildcard `*` host or path patterns.
- Fragments `#...` (forbidden by RFC 6749).
- Userinfo `user@host` confusion.
- Plaintext `http://` on non-loopback hosts (loopback `127.0.0.1`/`[::1]` allowed for native apps).
- Raw IP-literal redirect targets (non-loopback).
- Backslash or dot-segment traversal (`..`) inside redirect paths.
- Mobile custom URI schemes (`myapp://`) without reverse-DNS naming or instead of
  claimed HTTPS App Links / Universal Links.
- Open-redirect-prone query parameters (`?redirect=`, `?next=`, `?return_to=`).

Usage example:
    python3 scripts/05_auth_session/oauth_redirect_uri_validator.py --input redirects.txt --format json

Limitations & false-positive notes:
- Cannot verify whether the target authorization server enforces exact string
  matching vs prefix matching at runtime.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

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

TOOL_NAME = "oauth_redirect_uri_validator"
TOOL_VERSION = "0.1.0"
LOOPBACK = {"localhost", "127.0.0.1", "::1"}
OPEN_REDIRECT_QS = {"redirect", "next", "return", "return_to", "callback", "goto", "url"}


def validate_redirects(uris: list[str], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    seen: set[str] = set()

    for raw in uris:
        uri = raw.strip()
        if not uri or uri.startswith("#"):
            continue
        if uri in seen:
            continue
        seen.add(uri)

        if "*" in uri:
            findings.append(Finding("REDIRECT-WILDCARD", f"Wildcard redirect URI: '{uri}'", "high", "verified", uri, "Wildcards widen authorization-code interception risk.", "Register exact complete redirect URIs only.", "CWE-601", "high"))
        if "\\" in uri or "/../" in uri:
            findings.append(Finding("REDIRECT-TRAVERSAL-OR-BACKSLASH", f"Suspicious traversal/backslash in redirect URI: '{uri}'", "high", "verified", uri, "Parser differentials can turn relative/backslash paths into open redirects.", "Normalize and register canonical exact paths only.", "CWE-601", "high"))

        parsed = urlparse(uri)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()

        if not scheme:
            findings.append(Finding("REDIRECT-MISSING-SCHEME", f"Missing URI scheme: '{uri}'", "medium", "verified", uri, "RFC 6749 requires absolute redirect URIs.", "Provide a full absolute `https://` URI.", "CWE-20", "high"))
            continue
        if parsed.fragment:
            findings.append(Finding("REDIRECT-FRAGMENT", f"Fragment forbidden in redirect URI: '{uri}'", "medium", "verified", uri, "RFC 6749 Section 3.1.2 forbids `#` fragments.", "Remove the fragment component.", "CWE-20", "high"))
        if parsed.username is not None or parsed.password is not None:
            findings.append(Finding("REDIRECT-USERINFO", f"Userinfo '@' present in redirect URI: '{uri}'", "high", "verified", uri, "Userinfo obscures the true destination host.", "Remove userinfo from redirect URIs.", "CWE-601", "high"))

        if scheme == "http":
            if host not in LOOPBACK:
                findings.append(Finding("REDIRECT-HTTP-NON-LOOPBACK", f"Insecure HTTP redirect URI: '{uri}'", "high", "verified", uri, "Plaintext HTTP exposes authorization codes in transit.", "Require HTTPS (RFC 8252 loopback exception applies only to native apps).", "CWE-319", "high"))
        elif scheme == "https":
            try:
                ip_obj = ipaddress.ip_address(host)
                if not ip_obj.is_loopback:
                    findings.append(Finding("REDIRECT-RAW-IP", f"Non-loopback IP literal in redirect URI: '{uri}'", "medium", "potential", uri, "IP-literal redirect targets weaken domain-based TLS/ownership validation.", "Use a verified HTTPS hostname.", "CWE-297", "high"))
            except ValueError:
                pass
        elif scheme in {"javascript", "data", "file"}:
            findings.append(Finding("REDIRECT-DANGEROUS-SCHEME", f"Dangerous redirect scheme '{scheme}:' in '{uri}'", "critical", "verified", uri, "Non-web executable/file schemes must never be registered for OAuth redirects.", "Remove immediately and allowlist only HTTPS or verified mobile App/Universal Links.", "CWE-79", "high"))
        else:
            # Mobile custom URI scheme
            if "." not in scheme:
                findings.append(Finding("REDIRECT-MOBILE-WEAK-CUSTOM-SCHEME", f"Short custom mobile scheme '{scheme}:' lacks reverse-DNS namespace", "medium", "potential", uri, "RFC 8252 recommends reverse-DNS schemes (or better, claimed HTTPS App/Universal Links) to reduce scheme hijacking.", "Migrate to claimed HTTPS App Links / Universal Links with PKCE.", "CWE-939", "high"))
            else:
                findings.append(Finding("REDIRECT-MOBILE-CUSTOM-SCHEME", f"Mobile custom URI scheme registered: '{uri}'", "info", "potential", uri, "Custom schemes can still be claimed by another app; prefer claimed HTTPS App/Universal Links.", "Enforce PKCE `S256` and prefer HTTPS Universal/App Links.", "CWE-939", "high"))

        for qk, _ in parse_qsl(parsed.query, keep_blank_values=True):
            if qk.lower() in OPEN_REDIRECT_QS:
                findings.append(Finding("REDIRECT-NESTED-PARAM", f"Query param '{qk}' inside redirect URI risks chained open redirect", "low", "potential", uri, "Avoid embedding nested redirect parameters inside registered OAuth callbacks.", "Store post-login destination server-side tied to the `state` token.", "CWE-601", "medium"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"unique_uris_checked": len(seen)},
        limitations=["Offline allowlist audit only; verify exact-match server enforcement separately."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate OAuth/OIDC web and mobile redirect URI allowlists offline.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--input", help="TXT file (one URI per line) or JSON array of URIs.")
    group.add_argument("--uri", action="append", help="Inline redirect URI (repeatable).")
    add_common_args(parser, network=False)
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
            raw = path.read_text(encoding="utf-8")
            if path.suffix.lower() == ".json":
                data = json.loads(raw)
                if not isinstance(data, list):
                    raise ValueError("JSON input must be an array of URI strings.")
                uris = [str(x) for x in data]
            else:
                uris = raw.splitlines()
            target = str(path)
        else:
            uris = args.uri
            target = "inline-uris"
        report = validate_redirects(uris, target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
