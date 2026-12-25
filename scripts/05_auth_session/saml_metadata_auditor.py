#!/usr/bin/env python3
"""Safely audit SAML 2.0 metadata XML offline using `defusedxml` (XXE-safe).

Checks:
- `EntityDescriptor` / `EntitiesDescriptor` `validUntil` expiration.
- Plaintext `http://` URLs in `AssertionConsumerService`, `SingleLogoutService`,
  and `SingleSignOnService` `Location` attributes.
- Missing `WantAuthnRequestsSigned="true"` (IDPSSODescriptor) and
  `AuthnRequestsSigned="true"` / `WantAssertionsSigned="true"` (SPSSODescriptor).
- Deprecated SHA-1 / MD5 algorithm URIs in `DigestMethod`/`SigningMethod`.
- Embedded `ds:X509Certificate` expiry, key size, and signature hash (via optional `cryptography`).

Usage example:
    python3 scripts/05_auth_session/saml_metadata_auditor.py --input metadata.xml --format json

Limitations & false-positive notes:
- Strictly requires `defusedxml` so untrusted XML is never parsed with stdlib XML parsers.
- Does not verify XMLDSig cryptographic signatures on the metadata envelope itself.
"""

from __future__ import annotations

import argparse
import base64
import sys
from datetime import datetime, timezone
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

TOOL_NAME = "saml_metadata_auditor"
TOOL_VERSION = "0.1.0"

ENDPOINT_TAGS = {"AssertionConsumerService", "SingleLogoutService", "SingleSignOnService", "ArtifactResolutionService"}
WEAK_ALG_SUBSTRINGS = ("sha1", "md5", "rsa-sha1", "dsa-sha1")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _parse_iso(raw: str) -> datetime | None:
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def audit_saml_xml(xml_text: str, target: str, *, now_utc: datetime | None = None) -> ToolReport:
    started = utc_now_iso()
    now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    try:
        from defusedxml import ElementTree as DefusedET
    except ImportError as exc:
        raise ValueError("Package 'defusedxml' is required for safe SAML XML parsing.") from exc

    root = DefusedET.fromstring(xml_text)
    findings: list[Finding] = []
    cert_count = 0
    entity_id = root.attrib.get("entityID", target)

    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import dsa, rsa
    except ImportError:
        x509 = None  # type: ignore[assignment]

    for elem in root.iter():
        tag = _local(elem.tag)

        if tag in {"EntityDescriptor", "EntitiesDescriptor"}:
            vu = elem.attrib.get("validUntil")
            if vu:
                dt = _parse_iso(vu)
                if dt is None:
                    findings.append(
                        Finding(
                            rule_id="SAML-INVALID-VALIDUNTIL",
                            title="Malformed validUntil timestamp in SAML metadata",
                            severity="low",
                            status="verified",
                            target=entity_id,
                            description=f"Observed `validUntil={vu!r}`.",
                            remediation="Format `validUntil` as UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).",
                            confidence="high",
                        )
                    )
                elif dt <= now:
                    findings.append(
                        Finding(
                            rule_id="SAML-METADATA-EXPIRED",
                            title="SAML metadata validUntil has expired",
                            severity="high",
                            status="verified",
                            target=entity_id,
                            description=f"Metadata expired on {dt.isoformat()}.",
                            remediation="Refresh and re-verify federation metadata from the IdP/SP.",
                            cwe="CWE-298",
                            confidence="high",
                        )
                    )

        elif tag == "IDPSSODescriptor":
            if elem.attrib.get("WantAuthnRequestsSigned", "").lower() != "true":
                findings.append(
                    Finding(
                        rule_id="SAML-IDP-UNSIGNED-AUTHN-REQ",
                        title="IdP does not require signed AuthnRequests",
                        severity="low",
                        status="potential",
                        target=entity_id,
                        description="`IDPSSODescriptor` omits `WantAuthnRequestsSigned=\"true\"`.",
                        remediation="Enable signed AuthnRequests where supported by SPs.",
                        cwe="CWE-345",
                        confidence="medium",
                    )
                )

        elif tag == "SPSSODescriptor":
            if elem.attrib.get("WantAssertionsSigned", "").lower() != "true":
                findings.append(
                    Finding(
                        rule_id="SAML-SP-UNSIGNED-ASSERTIONS",
                        title="SP does not declare WantAssertionsSigned='true'",
                        severity="high",
                        status="verified",
                        target=entity_id,
                        description="Accepting unsigned SAML assertions exposes SSO to assertion-tampering risks.",
                        remediation="Require signed assertions (`WantAssertionsSigned=\"true\"`) and signed responses.",
                        cwe="CWE-347",
                        confidence="high",
                    )
                )
            if elem.attrib.get("AuthnRequestsSigned", "").lower() != "true":
                findings.append(
                    Finding(
                        rule_id="SAML-SP-AUTHN-REQ-UNSIGNED",
                        title="SP does not sign outgoing AuthnRequests",
                        severity="low",
                        status="potential",
                        target=entity_id,
                        description="`AuthnRequestsSigned` is not set to `true`.",
                        remediation="Sign outgoing AuthnRequests when paired with IdP validation.",
                        cwe="CWE-345",
                        confidence="medium",
                    )
                )

        elif tag in ENDPOINT_TAGS:
            loc_url = elem.attrib.get("Location", "")
            if loc_url.lower().startswith("http://"):
                findings.append(
                    Finding(
                        rule_id="SAML-HTTP-ENDPOINT",
                        title=f"SAML {tag} uses plaintext HTTP URL",
                        severity="high",
                        status="verified",
                        target=f"{entity_id} [{tag}]",
                        description=f"Location `{loc_url}` uses HTTP instead of HTTPS.",
                        remediation="Serve all SAML ACS/SSO/SLO endpoints strictly over HTTPS.",
                        cwe="CWE-319",
                        confidence="high",
                    )
                )

        elif tag in {"DigestMethod", "SignatureMethod", "SigningMethod"}:
            alg = elem.attrib.get("Algorithm", "").lower()
            if any(w in alg for w in WEAK_ALG_SUBSTRINGS):
                findings.append(
                    Finding(
                        rule_id="SAML-WEAK-ALGORITHM",
                        title=f"Weak SAML cryptographic algorithm URI in {tag}",
                        severity="high",
                        status="verified",
                        target=entity_id,
                        description=f"Observed deprecated algorithm `{alg}`.",
                        remediation="Migrate to SHA-256 (`rsa-sha256` / `xmlenc#sha256`) or stronger.",
                        cwe="CWE-327",
                        confidence="high",
                    )
                )

        elif tag == "X509Certificate" and elem.text:
            cert_count += 1
            if x509 is not None:
                b64_clean = "".join(elem.text.split())
                try:
                    cert = x509.load_der_x509_certificate(base64.b64decode(b64_clean))
                    if now > cert.not_valid_after_utc:
                        findings.append(
                            Finding(
                                rule_id="SAML-CERT-EXPIRED",
                                title="Embedded SAML X.509 certificate has expired",
                                severity="high",
                                status="verified",
                                target=f"{entity_id} [cert#{cert_count}]",
                                description=f"Expired at {cert.not_valid_after_utc.isoformat()}.",
                                remediation="Rotate the SAML signing/encryption certificate.",
                                cwe="CWE-298",
                                confidence="high",
                            )
                        )
                    pub = cert.public_key()
                    if isinstance(pub, (rsa.RSAPublicKey, dsa.DSAPublicKey)) and pub.key_size < 2048:
                        findings.append(
                            Finding(
                                rule_id="SAML-CERT-WEAK-KEY",
                                title=f"Embedded SAML certificate uses weak key ({pub.key_size} bits)",
                                severity="high",
                                status="verified",
                                target=f"{entity_id} [cert#{cert_count}]",
                                description="Keys under 2048 bits do not meet modern baselines.",
                                remediation="Reissue with >=2048-bit RSA or P-256 ECDSA.",
                                cwe="CWE-326",
                                confidence="high",
                            )
                        )
                    sig_hash = cert.signature_hash_algorithm.name.lower() if cert.signature_hash_algorithm else ""
                    if sig_hash in {"md5", "sha1"}:
                        findings.append(
                            Finding(
                                rule_id="SAML-CERT-WEAK-SIG",
                                title=f"Embedded SAML certificate uses weak hash ({sig_hash})",
                                severity="high",
                                status="verified",
                                target=f"{entity_id} [cert#{cert_count}]",
                                description=f"Deprecated signature hash `{sig_hash}`.",
                                remediation="Reissue certificate signed with SHA-256+.",
                                cwe="CWE-327",
                                confidence="high",
                            )
                        )
                except Exception:
                    findings.append(
                        Finding(
                            rule_id="SAML-CERT-PARSE-ERROR",
                            title="Could not decode embedded X509Certificate",
                            severity="low",
                            status="verified",
                            target=f"{entity_id} [cert#{cert_count}]",
                            description="Embedded certificate base64/DER block was malformed.",
                            remediation="Verify metadata export integrity.",
                            confidence="high",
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
        metadata={"entity_id": entity_id, "certificates_found": cert_count, "xxe_safe_parser": "defusedxml"},
        limitations=[
            "Does not cryptographically verify XMLDSig enveloping signatures.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit SAML 2.0 metadata XML offline using defusedxml.")
    parser.add_argument("--input", required=True, help="Path to SAML metadata XML file.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Metadata file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        report = audit_saml_xml(path.read_text(encoding="utf-8"), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except Exception as exc:
        if type(exc).__name__ in {"ParseError", "DefusedXmlException", "EntitiesForbidden", "DTDForbidden", "ExternalReferenceForbidden", "ValueError"}:
            logger.error("Invalid/unsafe SAML XML input: %s", exc)
            return EXIT_INPUT_ERROR
        logger.error("Runtime error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
