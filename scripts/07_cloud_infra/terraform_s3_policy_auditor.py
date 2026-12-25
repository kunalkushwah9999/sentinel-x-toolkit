#!/usr/bin/env python3
"""HCL-block-aware Terraform S3 security auditor offline.

Correlates `aws_s3_bucket` with companion resources (`aws_s3_bucket_acl`,
`aws_s3_bucket_public_access_block`, `aws_s3_bucket_server_side_encryption_configuration`,
`aws_s3_bucket_versioning`, `aws_s3_bucket_policy`) by resource reference.

Usage example:
    python3 scripts/07_cloud_infra/terraform_s3_policy_auditor.py --input ./infra --format json

Limitations & false-positive notes:
- Lightweight brace-counting HCL parser handles standard Terraform blocks without
  evaluating variables, locals, modules, or `terraform plan` JSON.
- Intentionally public static-website buckets should be reviewed carefully.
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

TOOL_NAME = "terraform_s3_policy_auditor"
TOOL_VERSION = "0.1.0"

RES_HDR_RE = re.compile(r'resource\s+"(aws_s3_bucket[^"]*)"\s+"([^"]+)"\s*\{')
BUCKET_REF_RE = re.compile(r"aws_s3_bucket\.([A-Za-z0-9_-]+)\.id")
PUBLIC_ACLS = {"public-read", "public-read-write", "authenticated-read", "website"}


def extract_tf_blocks(text: str) -> list[tuple[str, str, str]]:
    """Return list of (resource_type, resource_name, body_text)."""
    blocks: list[tuple[str, str, str]] = []
    pos = 0
    while True:
        m = RES_HDR_RE.search(text, pos)
        if not m:
            break
        rtype, rname = m.group(1), m.group(2)
        depth = 1
        idx = m.end()
        while idx < len(text) and depth > 0:
            ch = text[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            idx += 1
        body = text[m.end() : idx - 1]
        blocks.append((rtype, rname, body))
        pos = idx
    return blocks


def audit_tf_text(text: str, target: str) -> tuple[list[Finding], int]:
    blocks = extract_tf_blocks(text)
    buckets: dict[str, dict[str, object]] = {}
    findings: list[Finding] = []

    def bucket_entry(name: str) -> dict[str, object]:
        return buckets.setdefault(name, {"acl_ok": True, "pab_complete": False, "encrypted": False, "versioned": False})

    for rtype, rname, body in blocks:
        low_body = body.lower()
        if rtype == "aws_s3_bucket":
            entry = bucket_entry(rname)
            acl_m = re.search(r'\bacl\s*=\s*"([^"]+)"', body)
            if acl_m and acl_m.group(1).lower() in PUBLIC_ACLS:
                entry["acl_ok"] = False
                findings.append(
                    Finding(
                        rule_id="TF-S3-PUBLIC-ACL",
                        title=f"S3 bucket '{rname}' sets public ACL '{acl_m.group(1)}'",
                        severity="high",
                        status="verified",
                        target=f"{target} [aws_s3_bucket.{rname}]",
                        description="Public ACLs expose bucket contents or listings broadly.",
                        remediation="Use `private` ACLs with BucketOwnerEnforced ownership and explicit CloudFront/OAC if public delivery is needed.",
                        cwe="CWE-284",
                        confidence="high",
                    )
                )
            if "server_side_encryption_configuration" in low_body:
                entry["encrypted"] = True
            if re.search(r"versioning\s*\{[^}]*enabled\s*=\s*true", low_body, re.DOTALL):
                entry["versioned"] = True

        elif rtype == "aws_s3_bucket_acl":
            ref_m = BUCKET_REF_RE.search(body)
            bname = ref_m.group(1) if ref_m else rname
            acl_m = re.search(r'\bacl\s*=\s*"([^"]+)"', body)
            if acl_m and acl_m.group(1).lower() in PUBLIC_ACLS:
                bucket_entry(bname)["acl_ok"] = False
                findings.append(
                    Finding(
                        rule_id="TF-S3-PUBLIC-ACL",
                        title=f"S3 bucket ACL '{rname}' grants '{acl_m.group(1)}'",
                        severity="high",
                        status="verified",
                        target=f"{target} [aws_s3_bucket_acl.{rname}]",
                        description="Public S3 ACL risks unauthorized data exposure.",
                        remediation="Switch to `private` ACL or disable ACLs via `BucketOwnerEnforced`.",
                        cwe="CWE-284",
                        confidence="high",
                    )
                )

        elif rtype == "aws_s3_bucket_public_access_block":
            ref_m = BUCKET_REF_RE.search(body)
            bname = ref_m.group(1) if ref_m else rname
            entry = bucket_entry(bname)
            pab_flags = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
            missing = [f for f in pab_flags if not re.search(rf"\b{f}\s*=\s*true\b", low_body)]
            if missing:
                findings.append(
                    Finding(
                        rule_id="TF-S3-PAB-INCOMPLETE",
                        title=f"S3 public_access_block '{rname}' leaves flag(s) false/missing: {missing}",
                        severity="high",
                        status="verified",
                        target=f"{target} [aws_s3_bucket_public_access_block.{rname}]",
                        description="All four Block Public Access settings should be `true` for private buckets.",
                        remediation="Set all four flags (`block_public_acls`, `block_public_policy`, `ignore_public_acls`, `restrict_public_buckets`) to `true`.",
                        cwe="CWE-284",
                        confidence="high",
                    )
                )
            else:
                entry["pab_complete"] = True

        elif rtype == "aws_s3_bucket_server_side_encryption_configuration":
            ref_m = BUCKET_REF_RE.search(body)
            bucket_entry(ref_m.group(1) if ref_m else rname)["encrypted"] = True

        elif rtype == "aws_s3_bucket_versioning":
            ref_m = BUCKET_REF_RE.search(body)
            bname = ref_m.group(1) if ref_m else rname
            if re.search(r'\bstatus\s*=\s*"enabled"', low_body):
                bucket_entry(bname)["versioned"] = True

        elif rtype == "aws_s3_bucket_policy":
            if re.search(r'"principal"\s*:\s*(?:\*"|\*|(?:\{\s*"aws"\s*:\s*"\*"))', low_body) and '"condition"' not in low_body:
                findings.append(
                    Finding(
                        rule_id="TF-S3-PUBLIC-POLICY",
                        title=f"S3 bucket policy '{rname}' references Principal '*' without Condition",
                        severity="critical",
                        status="potential",
                        target=f"{target} [aws_s3_bucket_policy.{rname}]",
                        description="Wildcard Principal without a Condition block may expose bucket objects publicly.",
                        remediation="Restrict Principal ARNs or add explicit Conditions (`aws:SourceOrgID`, CloudFront OAC `aws:SourceArn`).",
                        cwe="CWE-284",
                        confidence="medium",
                    )
                )
            if "aws:securetransport" not in low_body:
                findings.append(
                    Finding(
                        rule_id="TF-S3-NO-TLS-POLICY",
                        title=f"S3 bucket policy '{rname}' does not enforce aws:SecureTransport",
                        severity="low",
                        status="potential",
                        target=f"{target} [aws_s3_bucket_policy.{rname}]",
                        description="Without a Deny statement for `aws:SecureTransport == false`, plaintext HTTP requests are not blocked by policy.",
                        remediation="Add a Deny policy statement when `aws:SecureTransport` is `false`.",
                        cwe="CWE-319",
                        confidence="medium",
                    )
                )

    for bname, state in buckets.items():
        if not state["pab_complete"]:
            findings.append(
                Finding(
                    rule_id="TF-S3-MISSING-PAB",
                    title=f"S3 bucket '{bname}' lacks complete aws_s3_bucket_public_access_block",
                    severity="medium",
                    status="potential",
                    target=f"{target} [aws_s3_bucket.{bname}]",
                    description="No fully-enabled `aws_s3_bucket_public_access_block` correlated in scanned file(s).",
                    remediation="Attach `aws_s3_bucket_public_access_block` with all four flags set to `true`.",
                    cwe="CWE-284",
                    confidence="medium",
                    false_positive_notes="May be defined in a separate module or `.tf` file.",
                )
            )
        if not state["encrypted"]:
            findings.append(
                Finding(
                    rule_id="TF-S3-MISSING-ENCRYPTION",
                    title=f"S3 bucket '{bname}' lacks explicit SSE encryption configuration",
                    severity="medium",
                    status="potential",
                    target=f"{target} [aws_s3_bucket.{bname}]",
                    description="Explicit KMS or AES256 encryption resource not found alongside bucket.",
                    remediation="Declare `aws_s3_bucket_server_side_encryption_configuration` (prefer KMS CMK for sensitive data).",
                    cwe="CWE-311",
                    confidence="medium",
                )
            )
        if not state["versioned"]:
            findings.append(
                Finding(
                    rule_id="TF-S3-MISSING-VERSIONING",
                    title=f"S3 bucket '{bname}' does not enable versioning",
                    severity="low",
                    status="potential",
                    target=f"{target} [aws_s3_bucket.{bname}]",
                    description="Versioning protects objects against accidental deletion or ransomware overwrite.",
                    remediation="Attach `aws_s3_bucket_versioning` with `status = \"Enabled\"`.",
                    cwe="CWE-693",
                    confidence="medium",
                )
            )

    return findings, len(buckets)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Terraform S3 configurations offline.")
    parser.add_argument("--input", required=True, help="Terraform .tf file or directory.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR

    files = [target] if target.is_file() else sorted(target.rglob("*.tf"))
    if not files:
        logger.error("No .tf files found under %s", target)
        return EXIT_INPUT_ERROR

    try:
        combined = "\n".join(fp.read_text(encoding="utf-8") for fp in files)
        findings, b_count = audit_tf_text(combined, str(target))
        report = ToolReport(
            tool=TOOL_NAME,
            version=TOOL_VERSION,
            mode="passive-offline",
            target=str(target),
            started_at=utc_now_iso(),
            finished_at=utc_now_iso(),
            findings=findings,
            metadata={"tf_files_scanned": len(files), "buckets_correlated": b_count},
            limitations=[
                "Does not evaluate Terraform variables, module calls, or account-level S3 Public Access Block.",
            ],
        )
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
