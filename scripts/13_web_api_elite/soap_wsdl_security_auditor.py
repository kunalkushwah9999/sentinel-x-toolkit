#!/usr/bin/env python3
"""Safe defusedxml SOAP / WSDL API security auditor (offline, zero SOAP payloads!).

Audits `.wsdl` / `.xml` SOAP service descriptions:
- Plaintext `http://` SOAP endpoint locations (`<soap:address location="http://..."/>`)
- Legacy `use="encoded"` / `style="rpc"` bindings (type-confusion/deser risk)
- Operations accepting sensitive parameter names (`xml`, `query`, `sql`, `xpath`, `cmd`, `url`, `file`, `path`, `userId`)
- Missing WS-Security (`wsse:` / `wsp:Policy`) declarations in the WSDL document

Usage example:
    python3 scripts/13_web_api_elite/soap_wsdl_security_auditor.py --input service.wsdl --format json

Limitations & false-positive notes:
- Offline WSDL contract review only; mTLS/gateway authentication is not visible inside WSDL XML.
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

TOOL_NAME = "soap_wsdl_security_auditor"
TOOL_VERSION = "0.1.0"
SENS_PARAM_RE = re.compile(r"(?:sql|query|xpath|xml|cmd|command|exec|url|uri|file|path|template|user_?id|account_?id|tenant_?id)", re.I)


def _local(tag: str) -> str:
    return tag.split("}", 1)[-1].lower() if "}" in tag else tag.lower()


def audit_wsdl(path: Path) -> ToolReport:
    from defusedxml import ElementTree as SafeET

    started = utc_now_iso()
    root = SafeET.parse(str(path)).getroot()
    findings: list[Finding] = []
    ops: list[str] = []
    endpoints: list[str] = []
    raw_txt = path.read_text(encoding="utf-8", errors="ignore")

    for elem in root.iter():
        lname = _local(elem.tag)
        if lname == "address":
            loc = elem.attrib.get("location", "")
            if loc:
                endpoints.append(loc)
                if loc.lower().startswith("http://"):
                    findings.append(Finding("SOAP-PLAINTEXT-ENDPOINT", f"SOAP endpoint uses plaintext HTTP: {loc}", "high", "verified", loc, "Unencrypted SOAP endpoints expose credentials and XML payloads in transit (CWE-319).", "Migrate SOAP binding addresses strictly to HTTPS.", "CWE-319", "high"))
        elif lname == "binding" and elem.attrib.get("style", "").lower() == "rpc":
            findings.append(Finding("SOAP-LEGACY-RPC-STYLE", f"SOAP binding '{elem.attrib.get('name', '?')}' uses legacy rpc style", "low", "verified", path.name, "Legacy `rpc/encoded` SOAP bindings widen parsing/interoperability risk.", "Prefer `document/literal` wrapped bindings.", "CWE-1104", "high"))
        elif lname == "body" and elem.attrib.get("use", "").lower() == "encoded":
            findings.append(Finding("SOAP-ENCODED-USE", "SOAP body declares deprecated use='encoded'", "medium", "verified", path.name, "SOAP encoded sections introduce complex deserialization/type parsing risk.", "Switch to `use='literal'`.", "CWE-502", "medium"))
        elif lname == "operation" and elem.attrib.get("name"):
            ops.append(elem.attrib["name"])
        elif lname in {"element", "part"}:
            pname = elem.attrib.get("name", "")
            if pname and SENS_PARAM_RE.search(pname):
                findings.append(Finding("SOAP-SENSITIVE-PARAM-REVIEW", f"SOAP schema defines high-risk parameter '{pname}'", "medium", "potential", f"{path.name}:{pname}", "Parameters named like query/xpath/url/file/userId warrant injection/SSRF/BOLA review.", "Enforce strict allowlists, parameterization, and ownership checks server-side.", "CWE-20", "medium"))

    if not re.search(r"(?:wsse|wsp:Policy|UsernameToken|SecurityToken)", raw_txt, re.I):
        findings.append(Finding("SOAP-NO-WS-SECURITY-POLICY", "WSDL lacks visible WS-Security / policy declaration", "low", "potential", path.name, "Confirm transport/gateway authentication (mTLS, OAuth, API key, WS-Security) protects all SOAP operations.", "Document and enforce authentication across every SOAP binding.", "CWE-306", "low"))

    return ToolReport(TOOL_NAME, TOOL_VERSION, "offline-wsdl", str(path), started, utc_now_iso(), findings, {"operations": sorted(set(ops)), "endpoints": endpoints}, ["XXE-safe defusedxml parser; offline contract review only."])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit SOAP/WSDL XML definitions offline (defusedxml).")
    parser.add_argument("--input", required=True, help="WSDL/XML file path.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("WSDL file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = audit_wsdl(path)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except Exception as exc:
        if "ParseError" in type(exc).__name__ or isinstance(exc, ValueError):
            logger.error("Invalid WSDL XML: %s", exc)
            return EXIT_INPUT_ERROR
        logger.error("Audit failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
