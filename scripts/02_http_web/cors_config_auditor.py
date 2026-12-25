#!/usr/bin/env python3
"""Offline auditor for CORS response headers and captured request/response pairs.

Accepts JSON containing one or more observations:
    [{"url": "https://api.example.test/me",
      "request_origin": "https://untrusted.example",
      "response_headers": {"Access-Control-Allow-Origin": "...",
                           "Access-Control-Allow-Credentials": "true"}}]

Usage example:
    python3 scripts/02_http_web/cors_config_auditor.py --input cors_samples.json --format json

Limitations & false-positive notes:
- Public, unauthenticated endpoints intentionally using `Access-Control-Allow-Origin: *`
  without credentials are safe for cross-origin reading.
- Origin reflection findings depend on synthetic test origins captured in the input;
  this script sends zero active HTTP requests.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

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

TOOL_NAME = "cors_config_auditor"
TOOL_VERSION = "0.1.0"

DANGEROUS_METHODS = {"PUT", "DELETE", "PATCH"}


def _norm_headers(raw: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in raw.items():
        if isinstance(v, list):
            out[str(k).strip().lower()] = ", ".join(str(x) for x in v)
        else:
            out[str(k).strip().lower()] = str(v).strip()
    return out


def analyze_cors_records(records: list[dict[str, Any]], target_label: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []

    for idx, rec in enumerate(records, 1):
        if not isinstance(rec, dict):
            raise ValueError(f"Record #{idx} must be a JSON object")
        url = str(rec.get("url", f"record-{idx}"))
        req_origin = rec.get("request_origin")
        headers = _norm_headers(rec.get("response_headers") or {})
        acao = headers.get("access-control-allow-origin", "")
        acac = headers.get("access-control-allow-credentials", "").lower() == "true"
        vary = headers.get("vary", "").lower()
        acam = headers.get("access-control-allow-methods", "")
        acah = headers.get("access-control-allow-headers", "")

        if not acao:
            continue

        if acao == "*" and acac:
            findings.append(
                Finding(
                    rule_id="CORS-WILDCARD-CREDENTIALS",
                    title="Wildcard Access-Control-Allow-Origin combined with credentials",
                    severity="high",
                    status="verified",
                    target=url,
                    description="CORS response specifies ACAO='*' alongside Access-Control-Allow-Credentials: true.",
                    remediation="Specify exact trusted origins and remove wildcard.",
                    cwe="CWE-942",
                    confidence="high",
                    evidence={"acao": acao, "acac": acac},
                )
            )
        elif acao == "*":
            findings.append(
                Finding(
                    rule_id="CORS-WILDCARD-ORIGIN",
                    title="Wildcard Access-Control-Allow-Origin observed",
                    severity="low",
                    status="potential",
                    target=url,
                    description="Any origin may read this response when credentials are not sent.",
                    remediation="Confirm endpoint contains only public data; otherwise use an explicit origin allowlist.",
                    cwe="CWE-942",
                    confidence="low",
                    evidence={"acao": acao, "acac": acac},
                    false_positive_notes="Safe and standard for public unauthenticated APIs or CDNs.",
                )
            )

        if acao.lower() == "null":
            findings.append(
                Finding(
                    rule_id="CORS-NULL-ORIGIN",
                    title="CORS trusts the 'null' origin",
                    severity="high" if acac else "medium",
                    status="verified" if acac else "potential",
                    target=url,
                    description="Sandboxed iframes and local files send Origin: null; trusting it can bypass origin isolation.",
                    remediation="Remove `null` from the CORS allowed-origin list.",
                    cwe="CWE-942",
                    confidence="high",
                    evidence={"acao": acao, "acac": acac},
                )
            )

        if req_origin and str(req_origin).strip().lower() == acao.lower() and acao not in {"*", "null"}:
            req_host = (urlparse(str(req_origin)).hostname or "").lower()
            target_host = (urlparse(url).hostname or "").lower()
            if req_host and req_host != target_host:
                findings.append(
                    Finding(
                        rule_id="CORS-CROSS-ORIGIN-REFLECTION",
                        title="Arbitrary cross-origin value reflected in Access-Control-Allow-Origin",
                        severity="high" if acac else "medium",
                        status="potential",
                        target=url,
                        description=f"Request Origin {req_origin!r} was echoed verbatim in ACAO (credentials={acac}).",
                        remediation="Validate Origin against a strict, anchored server-side allowlist (exact scheme, host, and port).",
                        cwe="CWE-942",
                        confidence="high" if acac else "medium",
                        evidence={"request_origin": req_origin, "acao": acao, "acac": acac},
                        false_positive_notes="Verify that the reflected origin is not an intentionally partnered frontend domain.",
                    )
                )

        if acao.lower().startswith("http://") and url.lower().startswith("https://"):
            findings.append(
                Finding(
                    rule_id="CORS-HTTPS-TRUSTS-HTTP",
                    title="HTTPS endpoint trusts plaintext HTTP origin",
                    severity="medium",
                    status="verified",
                    target=url,
                    description=f"HTTPS resource allows HTTP origin {acao!r}, exposing cross-origin interactions to network tampering.",
                    remediation="Permit HTTPS origins only in Access-Control-Allow-Origin.",
                    cwe="CWE-319",
                    confidence="high",
                    evidence={"acao": acao},
                )
            )

        if acao != "*" and "origin" not in [v.strip() for v in vary.split(",")]:
            findings.append(
                Finding(
                    rule_id="CORS-MISSING-VARY-ORIGIN",
                    title="Dynamic CORS response missing `Vary: Origin`",
                    severity="low",
                    status="potential",
                    target=url,
                    description="Responses that vary ACAO per request should include `Vary: Origin` to avoid shared-cache poisoning.",
                    remediation="Add `Vary: Origin` whenever ACAO is not static `*`.",
                    cwe="CWE-444",
                    confidence="medium",
                    evidence={"vary": headers.get("vary", "")},
                )
            )

        if acam:
            methods = {m.strip().upper() for m in acam.split(",") if m.strip()}
            if "*" in methods or (acao == "*" and methods & DANGEROUS_METHODS):
                findings.append(
                    Finding(
                        rule_id="CORS-BROAD-METHODS",
                        title="Overly permissive Access-Control-Allow-Methods",
                        severity="low",
                        status="potential",
                        target=url,
                        description=f"Preflight permits broad methods: {sorted(methods)}.",
                        remediation="Allow only the exact HTTP methods needed by trusted cross-origin clients.",
                        cwe="CWE-942",
                        confidence="medium",
                    )
                )

        if acah.strip() == "*" and acac:
            findings.append(
                Finding(
                    rule_id="CORS-WILDCARD-ALLOW-HEADERS",
                    title="Wildcard Access-Control-Allow-Headers with credentials",
                    severity="low",
                    status="verified",
                    target=url,
                    description="Avoid `*` in Access-Control-Allow-Headers for credentialed APIs; explicitly enumerate required headers.",
                    remediation="Enumerate allowed headers explicitly (e.g., `Content-Type, Authorization`).",
                    cwe="CWE-942",
                    confidence="medium",
                )
            )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target_label,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"records_analyzed": len(records)},
        limitations=[
            "Offline analysis only; does not send active Origin probes.",
            "Cannot distinguish partnered domains from untrusted domains without an external allowlist.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Analyze captured CORS headers offline.")
    parser.add_argument("--input", required=True, help="JSON file (object or list of capture objects).")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        records = [raw] if isinstance(raw, dict) else raw
        if not isinstance(records, list):
            raise ValueError("Input JSON must be an object or array of objects")
        report = analyze_cors_records(records, str(path))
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
