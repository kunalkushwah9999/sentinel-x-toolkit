#!/usr/bin/env python3
"""Verify exported asset hostnames are covered by X.509 certificate SAN inventories offline.

Supports reading a local PEM/DER cert directly (via `cryptography.x509`) OR a JSON SAN inventory
(`{"sans": ["*.example.test", "api.other.test"]}`), strictly matching RFC 6125 single-label
wildcard rules (`*.example.test` matches `app.example.test`, NOT `a.b.example.test` or apex!).

Usage example:
    python3 scripts/03_network_tls/tls_san_coverage_checker.py \
        --hosts assets.txt --cert server.pem --format json

Limitations & false-positive notes:
- Offline hostname-to-SAN matching only; does not validate chain trust or certificate expiry.
"""

from __future__ import annotations

import argparse
import json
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

TOOL_NAME = "tls_san_coverage_checker"
TOOL_VERSION = "0.1.0"


def _san_matches(host: str, pattern: str) -> bool:
    h = host.strip().lower().rstrip(".")
    p = pattern.strip().lower().rstrip(".")
    if h == p:
        return True
    # RFC 6125 single-label left-most wildcard only
    if p.startswith("*."):
        suffix = p[2:]
        if h.endswith("." + suffix):
            left = h[: -(len(suffix) + 1)]
            return bool(left) and "." not in left
    return False


def _load_sans(path: Path) -> list[str]:
    if path.suffix.lower() == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        return [str(x).strip().lower() for x in (data if isinstance(data, list) else data.get("sans", []))]
    from cryptography import x509

    blob = path.read_bytes()
    cert = x509.load_pem_x509_certificate(blob) if b"-----BEGIN CERTIFICATE-----" in blob else x509.load_der_x509_certificate(blob)
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        return [str(n).lower() for n in ext.value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        return []


def check_coverage(hosts: list[str], sans: list[str], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    covered: list[str] = []
    uncovered: list[str] = []

    if not sans:
        findings.append(Finding("TLS-SAN-EMPTY", "Certificate contains no DNS Subject Alternative Names (SANs)", "high", "verified", target, "Modern browsers ignore legacy CN matching and require SAN entries.", "Reissue certificate with explicit DNS SAN entries.", "CWE-297", "high"))

    for raw in hosts:
        h = raw.strip().lower().rstrip(".")
        if not h or h.startswith("#"):
            continue
        if any(_san_matches(h, pat) for pat in sans):
            covered.append(h)
        else:
            uncovered.append(h)
            findings.append(Finding("TLS-SAN-UNCOVERED-HOST", f"Hostname '{h}' is NOT covered by certificate SANs", "medium", "verified", h, "Serving this cert for the hostname causes TLS hostname-mismatch errors (RFC 6125).", "Issue a cert including this hostname (or add a single-label wildcard matching the exact label depth).", "CWE-297", "high", evidence={"sans_sample": sans[:10]}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"hosts_checked": len(covered) + len(uncovered), "covered_count": len(covered), "uncovered_count": len(uncovered), "sans": sans},
        limitations=["Matches DNS SANs using RFC 6125 single-label wildcard rules offline."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check asset hostname coverage against X.509 certificate SANs.")
    parser.add_argument("--hosts", required=True, help="TXT file with one hostname per line.")
    parser.add_argument("--cert", required=True, help="PEM/DER certificate or JSON SAN inventory.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    hp, cp = Path(args.hosts), Path(args.cert)
    if not hp.is_file() or not cp.is_file():
        logger.error("Both --hosts and --cert must exist.")
        return EXIT_INPUT_ERROR
    try:
        report = check_coverage(hp.read_text(encoding="utf-8").splitlines(), _load_sans(cp), str(cp))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, ImportError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
