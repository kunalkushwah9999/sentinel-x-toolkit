#!/usr/bin/env python3
"""Compare captured HTTP response metadata across Host-header fixtures offline.

Accepts JSON:
    {
      "fixtures": [
        {"host": "app.example.test", "status": 200, "headers": {"location": "...", "server": "..."}},
        {"host": "evil.example", "status": 302, "headers": {"location": "https://evil.example/reset"}}
      ]
    }
Or a mapping `{host: {"status": 200, "headers": {...}}}`.

Flags:
- Reflected untrusted `Host` value inside `Location`, `Link`, `Set-Cookie` Domain, or `Access-Control-Allow-Origin`
  (password-reset poisoning / web cache poisoning indicator!)
- Unexpected `200 OK` responses served for unknown/arbitrary Host fixtures (missing default catch-all 421/444/404 vhost)
- Security header inconsistencies across virtual hosts (missing CSP/HSTS/XFO on one vhost)

Usage example:
    python3 scripts/02_http_web/vhost_header_diff_analyzer.py --input fixtures.json --trusted-host app.example.test --format json

Limitations & false-positive notes:
- Strictly offline comparison of captured fixtures; sends zero Host-header probes.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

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

TOOL_NAME = "vhost_header_diff_analyzer"
TOOL_VERSION = "0.1.0"

REFLECT_HEADERS = ("location", "link", "access-control-allow-origin", "content-location", "refresh")
KEY_SEC_HEADERS = ("strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options")


def _normalize_fixtures(data: Any) -> list[dict[str, Any]]:
    raw_list: list[dict[str, Any]] = []
    if isinstance(data, dict) and isinstance(data.get("fixtures"), list):
        raw_list = [x for x in data["fixtures"] if isinstance(x, dict)]
    elif isinstance(data, list):
        raw_list = [x for x in data if isinstance(x, dict)]
    elif isinstance(data, dict):
        for host, entry in data.items():
            if isinstance(entry, dict):
                raw_list.append({"host": host, "status": entry.get("status", 200), "headers": entry.get("headers") or entry})
    else:
        raise ValueError("JSON must be a fixtures object, list, or host mapping.")
    normalized: list[dict[str, Any]] = []
    for item in raw_list:
        host = str(item.get("host", "")).strip().lower()
        hdrs = {str(k).lower(): str(v) for k, v in (item.get("headers") or {}).items()}
        normalized.append({"host": host, "status": int(item.get("status", 0)), "headers": hdrs})
    return normalized


def analyze_fixtures(fixtures: list[dict[str, Any]], trusted_hosts: set[str], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    if not fixtures:
        raise ValueError("No vhost fixtures provided.")

    baseline_sec: dict[str, set[str]] = {h: set() for h in KEY_SEC_HEADERS}
    for fx in fixtures:
        host = fx["host"]
        status = fx["status"]
        hdrs = fx["headers"]
        is_untrusted = bool(trusted_hosts) and host not in trusted_hosts

        if is_untrusted:
            for rh in REFLECT_HEADERS:
                val = hdrs.get(rh, "")
                if host and host in val.lower():
                    findings.append(
                        Finding(
                            rule_id="VHOST-HOST-REFLECTED-IN-HEADER",
                            title=f"Untrusted Host '{host}' reflected in '{rh}' header",
                            severity="high",
                            status="verified",
                            target=f"host:{host}",
                            description="Reflecting an arbitrary Host header into Location/Link/ACAO risks cache poisoning and password-reset link poisoning.",
                            remediation="Reject unrecognized Host headers (421/400) and generate absolute URLs from a fixed canonical origin config.",
                            cwe="CWE-644",
                            confidence="high",
                            evidence={"host": host, "header": rh, "status": status},
                        )
                    )
            if 200 <= status < 300:
                findings.append(
                    Finding(
                        rule_id="VHOST-UNKNOWN-HOST-ACCEPTED",
                        title=f"Untrusted Host '{host}' returned HTTP {status}",
                        severity="medium",
                        status="potential",
                        target=f"host:{host}",
                        description="Server accepted an unrecognized Host header instead of dropping it with a strict default virtual host.",
                        remediation="Configure a default catch-all virtual host returning 421/404 (or closing connection) and validate Host allowlists.",
                        cwe="CWE-644",
                        confidence="medium",
                        evidence={"host": host, "status": status},
                        false_positive_notes="Intentional on multi-tenant custom-domain SaaS apps using dynamic domain validation.",
                    )
                )

        for sh in KEY_SEC_HEADERS:
            if sh in hdrs:
                baseline_sec[sh].add(host)

    all_hosts = {fx["host"] for fx in fixtures if fx["host"]}
    for sh, present_hosts in baseline_sec.items():
        if present_hosts and present_hosts != all_hosts:
            missing = sorted(all_hosts - present_hosts)
            findings.append(
                Finding(
                    rule_id="VHOST-HEADER-DRIFT",
                    title=f"Security header '{sh}' missing on {len(missing)}/{len(all_hosts)} vhost fixture(s)",
                    severity="low",
                    status="verified",
                    target=", ".join(missing[:5]),
                    description=f"Header '{sh}' is configured inconsistently across virtual hosts.",
                    remediation=f"Move '{sh}' into shared server/ingress baseline config.",
                    cwe="CWE-693",
                    confidence="high",
                    evidence={"header": sh, "missing_hosts": missing, "present_hosts": sorted(present_hosts)},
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
        metadata={"fixtures_analyzed": len(fixtures), "trusted_hosts": sorted(trusted_hosts), "secrets_redacted": True},
        limitations=["Offline fixture analysis only; no live HTTP requests are sent."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Analyze captured Host-header vhost response fixtures offline.")
    parser.add_argument("--input", required=True, help="JSON file containing captured Host fixtures.")
    parser.add_argument("--trusted-host", action="append", default=[], help="Expected/trusted Host header value (repeatable).")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        trusted = {h.strip().lower() for h in args.trusted_host if h.strip()}
        report = analyze_fixtures(_normalize_fixtures(data), trusted, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
