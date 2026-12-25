#!/usr/bin/env python3
"""Safely parse Nmap XML exports offline using `defusedxml` into normalized defensive reports.

Zero network scanning — purely parses an existing `.xml` export produced by an
authorized assessment. Flags plaintext/high-risk exposed ports (Telnet, FTP, SMB,
RDP, Docker-TCP, Redis, MongoDB, Elasticsearch, unencrypted DB ports) and summarizes
service versions & host counts.

Usage example:
    python3 scripts/03_network_tls/nmap_xml_defensive_parser.py --input scan.xml --format json

Limitations & false-positive notes:
- Strictly requires `defusedxml`.
- Open port listings reflect snapshot timing and do not prove missing authentication.
"""

from __future__ import annotations

import argparse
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

TOOL_NAME = "nmap_xml_defensive_parser"
TOOL_VERSION = "0.1.0"

RISKY_PORTS = {
    21: ("medium", "FTP (plaintext auth/data)"),
    23: ("high", "Telnet (plaintext admin)"),
    445: ("high", "SMB"),
    1433: ("medium", "MSSQL"),
    2375: ("critical", "Unencrypted Docker API"),
    3306: ("medium", "MySQL"),
    3389: ("high", "RDP"),
    5432: ("medium", "PostgreSQL"),
    6379: ("high", "Redis"),
    9200: ("high", "Elasticsearch HTTP"),
    27017: ("high", "MongoDB"),
}


def parse_nmap_xml(xml_text: str, target: str) -> ToolReport:
    started = utc_now_iso()
    try:
        from defusedxml import ElementTree as DefusedET
    except ImportError as exc:
        raise ValueError("Package 'defusedxml' is required for safe Nmap XML parsing.") from exc

    root = DefusedET.fromstring(xml_text)
    if root.tag != "nmaprun":
        raise ValueError(f"Expected <nmaprun> root tag, got <{root.tag}>.")

    hosts_summary: list[dict[str, Any]] = []
    findings: list[Finding] = []
    total_open = 0

    for host in root.findall("host"):
        status_el = host.find("status")
        state = status_el.attrib.get("state", "unknown") if status_el is not None else "unknown"
        addr_el = host.find("address")
        ip = addr_el.attrib.get("addr", "unknown") if addr_el is not None else "unknown"
        hn_el = host.find("./hostnames/hostname")
        hostname = hn_el.attrib.get("name") if hn_el is not None else None
        open_ports: list[dict[str, Any]] = []

        for port in host.findall("./ports/port"):
            p_state = port.find("state")
            if p_state is None or p_state.attrib.get("state") != "open":
                continue
            total_open += 1
            p_num = int(port.attrib.get("portid", 0))
            proto = port.attrib.get("protocol", "tcp")
            svc = port.find("service")
            svc_name = svc.attrib.get("name", "") if svc is not None else ""
            product = svc.attrib.get("product", "") if svc is not None else ""
            version = svc.attrib.get("version", "") if svc is not None else ""
            open_ports.append(
                {
                    "port": p_num,
                    "protocol": proto,
                    "service": svc_name,
                    "product": product,
                    "version": version,
                }
            )

            if p_num in RISKY_PORTS:
                sev, label = RISKY_PORTS[p_num]
                findings.append(
                    Finding(
                        rule_id="NMAP-EXPOSED-RISKY-PORT",
                        title=f"High-risk/sensitive port {p_num}/{proto} ({label}) open on {ip}",
                        severity=sev,
                        status="potential",
                        target=f"{ip}:{p_num}/{proto}",
                        description=f"Service={svc_name!r}, product={product!r}, version={version!r}. Verify network ACLs and authentication.",
                        remediation="Restrict exposure to private/VPN networks, enforce TLS, and verify strong authentication.",
                        cwe="CWE-284",
                        confidence="medium",
                        false_positive_notes="Internal assessment exports may intentionally show DB/admin services reachable only from authorized subnets.",
                    )
                )

            if product and version:
                findings.append(
                    Finding(
                        rule_id="NMAP-SERVICE-VERSION-DISCLOSED",
                        title=f"Service banner discloses version on {ip}:{p_num} ({product} {version})",
                        severity="info",
                        status="verified",
                        target=f"{ip}:{p_num}/{proto}",
                        description="Review patch status against vendor advisories and minimize unnecessary version banners.",
                        remediation="Keep service patched and suppress verbose version banners where supported.",
                        cwe="CWE-200",
                        confidence="high",
                    )
                )

        hosts_summary.append({"ip": ip, "hostname": hostname, "state": state, "open_port_count": len(open_ports), "open_ports": open_ports})

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"host_count": len(hosts_summary), "total_open_ports": total_open, "hosts": hosts_summary, "xxe_safe_parser": "defusedxml"},
        limitations=["Parses saved Nmap XML only; performs zero network scanning."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Safely parse Nmap XML exports offline using defusedxml.")
    parser.add_argument("--input", required=True, help="Path to saved Nmap XML export.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Nmap XML file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        report = parse_nmap_xml(path.read_text(encoding="utf-8"), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except Exception as exc:
        if type(exc).__name__ in {"ParseError", "DefusedXmlException", "EntitiesForbidden", "DTDForbidden", "ExternalReferenceForbidden", "ValueError"}:
            logger.error("Invalid/unsafe Nmap XML: %s", exc)
            return EXIT_INPUT_ERROR
        if isinstance(exc, OSError):
            logger.error("I/O error: %s", exc)
            return EXIT_RUNTIME_ERROR
        raise


if __name__ == "__main__":
    raise SystemExit(main())
