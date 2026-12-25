#!/usr/bin/env python3
"""Summarize TLS SNI, destination port, and protocol metadata from packet-summary JSON/CSV exports.

Accepts exported packet metadata (`tshark -T json` simplified or CSV: `src_ip,dst_ip,dst_port,proto,tls_sni,tls_version`).
- Summarizes top destination ports, unique SNIs, and TLS versions
- Flags plaintext sensitive ports (`21`, `23`, `80`, `110`, `143`, `389`) and legacy TLS (`SSLv3`, `TLSv1.0`, `TLSv1.1`)
- Anonymizes source IPs (`src_<hash>`) by default so end-user IPs are not exposed in reports!

Usage example:
    python3 scripts/03_network_tls/pcap_metadata_summarizer.py --input packets.csv --format json

Limitations & false-positive notes:
- Processes pre-exported JSON/CSV packet summaries only (does not capture traffic or read raw `.pcap`).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import sys
from collections import Counter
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

TOOL_NAME = "pcap_metadata_summarizer"
TOOL_VERSION = "0.1.0"
CLEARTEXT_PORTS = {21, 23, 80, 110, 143, 389}
OLD_TLS = {"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1", "0x0300", "0x0301", "0x0302"}


def _anon_ip(raw: str) -> str:
    return f"src_{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:8]}" if raw else "src_unknown"


def _load_rows(path: Path) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
        return [r for r in (data if isinstance(data, list) else data.get("packets", [])) if isinstance(r, dict)]
    return [{(k or "").strip().lower(): (v or "") for k, v in r.items()} for r in csv.DictReader(io.StringIO(text))]


def summarize_packets(rows: list[dict[str, Any]], target: str) -> ToolReport:
    started = utc_now_iso()
    ports: Counter[int] = Counter()
    snis: Counter[str] = Counter()
    tls_vers: Counter[str] = Counter()
    src_hashes: set[str] = set()
    findings: list[Finding] = []
    cleartext_seen: set[int] = set()
    old_tls_seen: set[str] = set()

    for r in rows:
        src_hashes.add(_anon_ip(str(r.get("src_ip") or "")))
        raw_p = str(r.get("dst_port") or "").strip()
        if raw_p.isdigit():
            p = int(raw_p)
            ports[p] += 1
            if p in CLEARTEXT_PORTS:
                cleartext_seen.add(p)
        sni = str(r.get("tls_sni") or r.get("sni") or "").strip().lower()
        if sni:
            snis[sni] += 1
        tv = str(r.get("tls_version") or "").strip()
        if tv:
            tls_vers[tv] += 1
            if tv.lower().replace(" ", "") in OLD_TLS:
                old_tls_seen.add(tv)

    for p in sorted(cleartext_seen):
        findings.append(Finding("PCAP-CLEARTEXT-PORT", f"Traffic observed to cleartext protocol port {p} ({ports[p]} record(s))", "medium", "verified", f"port:{p}", "Cleartext protocol traffic exposes credentials and payloads to passive sniffing.", "Migrate service traffic to encrypted TLS equivalents.", "CWE-319", "high", evidence={"port": p, "count": ports[p]}))
    for tv in sorted(old_tls_seen):
        findings.append(Finding("PCAP-LEGACY-TLS", f"Legacy TLS version '{tv}' observed in packet summary ({tls_vers[tv]} record(s))", "high", "verified", tv, "Deprecated TLS handshake versions weaken transport confidentiality.", "Disable SSLv3/TLS 1.0/TLS 1.1 on servers and clients.", "CWE-327", "high", evidence={"version": tv, "count": tls_vers[tv]}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "records_processed": len(rows),
            "unique_anonymized_sources": len(src_hashes),
            "top_ports": dict(ports.most_common(20)),
            "top_snis": dict(snis.most_common(20)),
            "tls_versions": dict(tls_vers.most_common(10)),
            "source_ips_anonymized": True,
        },
        limitations=["Summarizes exported JSON/CSV packet metadata only; source IPs are hashed."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Summarize TLS SNI/port metadata from packet summary JSON/CSV.")
    parser.add_argument("--input", required=True, help="Exported JSON or CSV packet metadata file.")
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
        report = summarize_packets(_load_rows(path), str(path))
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
