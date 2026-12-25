#!/usr/bin/env python3
"""Offline AWS IAM JSON policy linter for least-privilege and escalation risks.

Checks:
- `Effect: Allow` with `Action: "*"` / `service:*` / `Resource: "*"`.
- `NotAction` / `NotResource` combined with `Allow` (fail-open trap).
- Public `Principal: "*"` without restrictive `Condition`.
- Privilege-escalation actions (`iam:PassRole`, `iam:CreatePolicyVersion`,
  `iam:AttachRolePolicy`, `iam:PutRolePolicy`, `sts:AssumeRole` on `*`).
- Sensitive data-plane actions (`s3:GetObject`, `kms:Decrypt`, `secretsmanager:GetSecretValue`)
  scoped to wildcard `Resource: "*"`.

Usage example:
    python3 scripts/07_cloud_infra/aws_iam_policy_linter.py --input policy.json --format json

Limitations & false-positive notes:
- Evaluates a single IAM policy document offline; AWS Organizations SCPs,
  permission boundaries, and VPC endpoint conditions are not modeled.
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

TOOL_NAME = "aws_iam_policy_linter"
TOOL_VERSION = "0.1.0"

PRIVESC_ACTIONS = {
    "iam:passrole",
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachrolepolicy",
    "iam:attachuserpolicy",
    "iam:attachgrouppolicy",
    "iam:putrolepolicy",
    "iam:putuserpolicy",
    "iam:updateassumerolepolicy",
    "iam:createaccesskey",
}
SENSITIVE_WILDCARD_ACTIONS = {
    "s3:getobject",
    "s3:putobject",
    "s3:deleteobject",
    "kms:decrypt",
    "secretsmanager:getsecretvalue",
    "ssm:getparameter",
    "ssm:getparameters",
    "sts:assumerole",
}


def _to_list(val: Any) -> list[str]:
    if isinstance(val, str):
        return [val]
    if isinstance(val, list):
        return [str(x) for x in val]
    return []


def _is_wildcard_principal(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for v in principal.values():
            if v == "*" or (isinstance(v, list) and "*" in v):
                return True
    return False


def audit_iam_policy(policy: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    raw_stmts = policy.get("Statement")
    if isinstance(raw_stmts, dict):
        stmts = [raw_stmts]
    elif isinstance(raw_stmts, list):
        stmts = raw_stmts
    else:
        raise ValueError("IAM policy must contain a 'Statement' object or array.")

    findings: list[Finding] = []
    for idx, stmt in enumerate(stmts, 1):
        if not isinstance(stmt, dict):
            raise ValueError(f"Statement #{idx} must be an object.")
        sid = str(stmt.get("Sid") or f"stmt-{idx}")
        loc = f"{target} [{sid}]"
        effect = str(stmt.get("Effect", "")).lower()
        if effect != "allow":
            continue

        actions = [a.lower() for a in _to_list(stmt.get("Action"))]
        resources = _to_list(stmt.get("Resource"))
        has_condition = bool(stmt.get("Condition"))
        res_is_star = "*" in resources

        if "NotAction" in stmt:
            findings.append(
                Finding(
                    rule_id="IAM-ALLOW-NOTACTION",
                    title="Allow statement uses NotAction (implicit broad grant)",
                    severity="high",
                    status="potential",
                    target=loc,
                    description="`Effect: Allow` with `NotAction` grants every AWS action not explicitly excluded, including newly launched services.",
                    remediation="Replace `NotAction` with an explicit allowlist of required `Action` entries.",
                    cwe="CWE-250",
                    confidence="high",
                )
            )

        if "NotResource" in stmt:
            findings.append(
                Finding(
                    rule_id="IAM-ALLOW-NOTRESOURCE",
                    title="Allow statement uses NotResource (implicit broad grant)",
                    severity="medium",
                    status="potential",
                    target=loc,
                    description="`NotResource` combined with `Allow` risks matching unintended resources.",
                    remediation="Scope `Resource` explicitly by ARN.",
                    cwe="CWE-250",
                    confidence="high",
                )
            )

        if _is_wildcard_principal(stmt.get("Principal")) and not has_condition:
            findings.append(
                Finding(
                    rule_id="IAM-PUBLIC-PRINCIPAL",
                    title="Allow statement grants unrestricted Principal: '*' without Condition",
                    severity="critical",
                    status="verified",
                    target=loc,
                    description="Resource/trust policy permits anonymous or any AWS account without conditional restriction.",
                    remediation="Specify explicit AWS account/role ARNs or add strict `Condition` keys (`aws:SourceOrgID`, `aws:SourceArn`, etc.).",
                    cwe="CWE-284",
                    confidence="high",
                )
            )

        if "*" in actions and res_is_star:
            findings.append(
                Finding(
                    rule_id="IAM-FULL-ADMIN",
                    title="Full administrator wildcard grant (Action: '*' on Resource: '*')",
                    severity="critical",
                    status="verified",
                    target=loc,
                    description="Grants unrestricted access to all actions across all resources.",
                    remediation="Decompose into narrowly scoped task-specific policies.",
                    cwe="CWE-250",
                    confidence="high",
                )
            )
        elif any(a == "*" or a.endswith(":*") for a in actions):
            wild_svcs = [a for a in actions if a == "*" or a.endswith(":*")]
            findings.append(
                Finding(
                    rule_id="IAM-SERVICE-WILDCARD",
                    title=f"Wildcard action grant(s): {wild_svcs}",
                    severity="high" if res_is_star else "medium",
                    status="verified",
                    target=loc,
                    description="Service-level wildcard actions grant read/write/delete permissions beyond least privilege.",
                    remediation="Enumerate only the exact API actions required.",
                    cwe="CWE-250",
                    confidence="high",
                )
            )

        privesc_hits = sorted(set(actions) & PRIVESC_ACTIONS)
        if privesc_hits and (res_is_star or not has_condition):
            findings.append(
                Finding(
                    rule_id="IAM-PRIVESC-ACTION",
                    title=f"Privilege-escalation capable IAM action(s): {privesc_hits}",
                    severity="high",
                    status="potential",
                    target=loc,
                    description="IAM actions modifying policies/roles or passing roles can enable privilege escalation when unrestricted.",
                    remediation="Restrict `Resource` ARNs and enforce `iam:PassedToService` / permission boundaries.",
                    cwe="CWE-269",
                    confidence="high",
                )
            )

        sens_hits = sorted(set(actions) & SENSITIVE_WILDCARD_ACTIONS)
        if sens_hits and res_is_star:
            findings.append(
                Finding(
                    rule_id="IAM-SENSITIVE-WILDCARD-RESOURCE",
                    title=f"Sensitive action(s) {sens_hits} scoped to Resource: '*'",
                    severity="medium",
                    status="verified",
                    target=loc,
                    description="Data-plane/secret/role actions apply across all resources in the account.",
                    remediation="Pin `Resource` to exact bucket prefixes, KMS key ARNs, secret ARNs, or target role ARNs.",
                    cwe="CWE-250",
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
        metadata={"version": policy.get("Version"), "statement_count": len(stmts)},
        limitations=[
            "Does not evaluate AWS Organizations SCPs, permission boundaries, or resource-based policy interactions.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Lint AWS IAM JSON policies offline.")
    parser.add_argument("--input", required=True, help="Path to IAM policy JSON file.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Policy file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        policy = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(policy, dict):
            raise ValueError("IAM policy root must be a JSON object.")
        report = audit_iam_policy(policy, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, json.JSONDecodeError) as exc:
        logger.error("Invalid IAM policy JSON: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
