#!/usr/bin/env python3
"""Safe defusedxml converter from Burp Suite XML issue exports to SENTINEL-X report JSON.

Bridges Burp Suite Community/Professional exports cleanly into SENTINEL-X downstream tools
(`finding_deduplicator.py`, `sarif_exporter.py`, `cwe_risk_prioritizer.py`, `agent_triage_bundle_builder.py`):
- Parses `<issues><issue>...</issue></issues>` using `defusedxml` (XXE-safe!)
- Strips HTML tags from issue descriptions/remediations and drops raw HTTP request/response bodies
  (never leaks cookies, Bearer tokens, or sensitive payloads!)
- Maps Burp severity (`High`/`Medium`/`Low`/`Information`) and extracts CWE IDs from `<vulnerabilityClassifications>`
- Tags every imported issue strictly as `status="potential"` so automated scanner hits are never
  over-claimed as verified without human validation!

Usage example:
    python3 scripts/13_web_api_elite/burp_issue_to_sentinelx_converter.py \
        --input burp_issues.xml --format json --output burp_normalized.json

Limitations & false-positive notes:
- Offline XML parser only; raw HTTP evidence remains inside your local Burp project file.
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

TOOL_NAME = "burp_issue_to_sentinelx_converter"
TOOL_VERSION = "0.1.0"
TAG_RE = re.compile(r"<[^>]+>")
CWE_RE = re.compile(r"CWE-\d+", re.I)
SEV_MAP = {"high": "high", "medium": "medium", "low": "low", "information": "info", "info": "info"}
CONF_MAP = {"certain": "high", "firm": "medium", "tentative": "low"}


def _clean(text: str | None, limit: int = 320) -> str:
    if not text:
        return ""
    stripped = re.sub(r"\s+", " ", TAG_RE.sub(" ", text)).strip()
    return stripped[:limit]


def convert_burp_issues(xml_path: Path) -> ToolReport:
    from defusedxml import ElementTree as SafeET

    started = utc_now_iso()
    root = SafeET.parse(str(xml_path)).getroot()
    if root.tag != "issues":
        raise ValueError(f"Expected Burp XML root <issues>, got <{root.tag}>.")

    findings: list[Finding] = []
    for idx, issue in enumerate(root.findall("issue"), 1):
        name = _clean(issue.findtext("name"), 140) or f"Burp Issue {idx}"
        itype = _clean(issue.findtext("type"), 40) or "unknown"
        host = _clean(issue.findtext("host"), 160)
        path = _clean(issue.findtext("path"), 200)
        sev = SEV_MAP.get(_clean(issue.findtext("severity")).lower(), "info")
        conf = CONF_MAP.get(_clean(issue.findtext("confidence")).lower(), "low")
        cls_txt = _clean(issue.findtext("vulnerabilityClassifications"), 400)
        cwe_match = CWE_RE.search(cls_txt)
        cwe = cwe_match.group(0).upper() if cwe_match else None
        desc = _clean(issue.findtext("issueBackground") or issue.findtext("issueDetail"), 300) or "Imported Burp Suite issue (raw HTTP traffic omitted)."
        rem = _clean(issue.findtext("remediationBackground") or issue.findtext("remediationDetail"), 300) or "Verify issue manually in Burp Repeater using authorized test accounts and apply appropriate fix."
        findings.append(
            Finding(
                rule_id=f"BURP-{itype}",
                title=name,
                severity=sev,
                status="potential",
                target=f"{host}{path}" if host or path else f"issue-{idx}",
                description=desc,
                remediation=rem,
                cwe=cwe,
                confidence=conf,
                evidence={"burp_type": itype, "raw_http_omitted": True},
                false_positive_notes="Imported scanner/manual export; status kept 'potential' pending verification.",
            )
        )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-burp-converter",
        target=str(xml_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"issues_converted": len(findings), "raw_http_omitted": True},
        limitations=["Drops all raw request/response bodies to prevent leaking credentials or PII; XXE-safe via defusedxml."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Convert Burp Suite XML issue exports into SENTINEL-X JSON.")
    parser.add_argument("--input", required=True, help="Burp Suite XML <issues> export file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Input XML file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = convert_burp_issues(path)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except Exception as exc:
        if "ParseError" in type(exc).__name__ or isinstance(exc, ValueError):
            logger.error("Invalid Burp XML: %s", exc)
            return EXIT_INPUT_ERROR
        logger.error("Conversion failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
