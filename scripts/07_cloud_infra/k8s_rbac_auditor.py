#!/usr/bin/env python3
"""Audit Kubernetes RBAC manifests (`Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding`).

Flags:
- Wildcard `*` verbs, resources, or apiGroups.
- Secret read/list/watch/get exposure (`secrets`).
- High-risk escalation primitives (`pods/exec`, `pods/attach`, `impersonate`,
  `escalate`, `bind`, `nodes/proxy`, webhook mutations).
- `cluster-admin` or privileged bindings to broad groups (`system:authenticated`,
  `system:unauthenticated`, or `default` ServiceAccount).

Usage example:
    python3 scripts/07_cloud_infra/k8s_rbac_auditor.py --input rbac.yaml --format json

Limitations & false-positive notes:
- Built-in Kubernetes system roles (`system:*`) intentionally hold broad control-plane
  privileges; review custom roles with highest priority.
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

TOOL_NAME = "k8s_rbac_auditor"
TOOL_VERSION = "0.1.0"

ESCALATION_VERBS = {"impersonate", "escalate", "bind"}
SENSITIVE_RESOURCES = {"secrets", "pods/exec", "pods/attach", "pods/portforward", "nodes/proxy", "serviceaccounts/token", "mutatingwebhookconfigurations", "validatingwebhookconfigurations"}
WRITE_OR_READ_VERBS = {"*", "get", "list", "watch", "create", "update", "patch", "delete"}
BROAD_GROUPS = {"system:unauthenticated", "system:authenticated"}


def audit_rbac_docs(docs: list[dict[str, Any]], source_label: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    rbac_objects = 0

    for idx, doc in enumerate(docs, 1):
        kind = str(doc.get("kind", ""))
        if kind not in {"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"}:
            continue
        rbac_objects += 1
        meta = doc.get("metadata") or {}
        name = str(meta.get("name", f"doc-{idx}"))
        ns = str(meta.get("namespace", "cluster"))
        target = f"{source_label} [{kind} {ns}/{name}]"

        if kind in {"Role", "ClusterRole"}:
            for r_idx, rule in enumerate(doc.get("rules") or [], 1):
                if not isinstance(rule, dict):
                    continue
                verbs = {str(v).lower() for v in (rule.get("verbs") or [])}
                resources = {str(r).lower() for r in (rule.get("resources") or [])}
                groups = {str(g).lower() for g in (rule.get("apiGroups") or [])}
                r_target = f"{target} rule#{r_idx}"

                if "*" in verbs and ("*" in resources or "*" in groups):
                    findings.append(
                        Finding(
                            rule_id="K8S-RBAC-WILDCARD-ALL",
                            title="RBAC rule grants wildcard verbs and resources/apiGroups",
                            severity="critical" if kind == "ClusterRole" else "high",
                            status="verified",
                            target=r_target,
                            description=f"verbs={sorted(verbs)}, resources={sorted(resources)}, apiGroups={sorted(groups)}.",
                            remediation="Replace wildcards with explicit least-privilege apiGroups, resources, and verbs.",
                            cwe="CWE-250",
                            confidence="high",
                        )
                    )
                elif "*" in verbs:
                    findings.append(
                        Finding(
                            rule_id="K8S-RBAC-WILDCARD-VERBS",
                            title="RBAC rule grants wildcard verbs (*)",
                            severity="high",
                            status="verified",
                            target=r_target,
                            description=f"Rule allows all verbs on {sorted(resources)}.",
                            remediation="Enumerate only the exact verbs required.",
                            cwe="CWE-250",
                            confidence="high",
                        )
                    )
                elif "*" in resources:
                    findings.append(
                        Finding(
                            rule_id="K8S-RBAC-WILDCARD-RESOURCES",
                            title="RBAC rule grants access to wildcard resources (*)",
                            severity="high",
                            status="verified",
                            target=r_target,
                            description=f"Rule grants {sorted(verbs)} across all resources.",
                            remediation="Enumerate specific resource names explicitly.",
                            cwe="CWE-250",
                            confidence="high",
                        )
                    )

                esc_verbs = sorted(verbs & ESCALATION_VERBS)
                if esc_verbs:
                    findings.append(
                        Finding(
                            rule_id="K8S-RBAC-ESCALATION-VERB",
                            title=f"RBAC rule grants privilege-escalation verb(s): {esc_verbs}",
                            severity="critical",
                            status="potential",
                            target=r_target,
                            description="Verbs `impersonate`, `escalate`, or `bind` can bypass RBAC least-privilege boundaries.",
                            remediation="Restrict these verbs strictly to controlled cluster-admin automation.",
                            cwe="CWE-269",
                            confidence="high",
                        )
                    )

                sens_res = sorted(resources & SENSITIVE_RESOURCES)
                if sens_res and (verbs & WRITE_OR_READ_VERBS):
                    sev = "critical" if "secrets" in sens_res and (kind == "ClusterRole" or "list" in verbs or "*" in verbs) else "high"
                    findings.append(
                        Finding(
                            rule_id="K8S-RBAC-SENSITIVE-RESOURCE",
                            title=f"RBAC rule exposes sensitive resource(s): {sens_res}",
                            severity=sev,
                            status="potential",
                            target=r_target,
                            description=f"Verbs {sorted(verbs)} granted on sensitive resource(s) {sens_res}.",
                            remediation="Scope access using `resourceNames` or remove unnecessary access to secrets/exec/webhooks.",
                            cwe="CWE-250",
                            confidence="high",
                        )
                    )

        else:  # RoleBinding / ClusterRoleBinding
            role_ref = doc.get("roleRef") or {}
            ref_name = str(role_ref.get("name", ""))
            is_cluster_admin = ref_name == "cluster-admin"
            for subj in doc.get("subjects") or []:
                if not isinstance(subj, dict):
                    continue
                s_kind = str(subj.get("kind", ""))
                s_name = str(subj.get("name", ""))
                if s_kind == "Group" and s_name in BROAD_GROUPS:
                    findings.append(
                        Finding(
                            rule_id="K8S-RBAC-BROAD-GROUP-BINDING",
                            title=f"Binding grants '{ref_name}' to broad group '{s_name}'",
                            severity="critical" if (is_cluster_admin or s_name == "system:unauthenticated") else "high",
                            status="verified",
                            target=target,
                            description=f"{kind} binds `{ref_name}` to `{s_name}`.",
                            remediation="Bind roles strictly to named least-privilege groups or dedicated ServiceAccounts.",
                            cwe="CWE-284",
                            confidence="high",
                        )
                    )
                if is_cluster_admin and s_kind == "ServiceAccount" and s_name == "default":
                    findings.append(
                        Finding(
                            rule_id="K8S-RBAC-DEFAULT-SA-ADMIN",
                            title="cluster-admin bound to 'default' ServiceAccount",
                            severity="critical",
                            status="verified",
                            target=target,
                            description="Any pod using the namespace default ServiceAccount inherits full cluster-admin.",
                            remediation="Create a dedicated ServiceAccount with narrowly scoped RBAC permissions.",
                            cwe="CWE-250",
                            confidence="high",
                        )
                    )
                elif is_cluster_admin:
                    findings.append(
                        Finding(
                            rule_id="K8S-RBAC-CLUSTER-ADMIN-BINDING",
                            title=f"cluster-admin role bound to {s_kind} '{s_name}'",
                            severity="high",
                            status="potential",
                            target=target,
                            description="Verify this subject strictly requires unrestricted cluster-admin access.",
                            remediation="Replace cluster-admin with custom scoped roles wherever possible.",
                            cwe="CWE-250",
                            confidence="medium",
                        )
                    )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=source_label,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"rbac_objects_audited": rbac_objects},
        limitations=[
            "Single-manifest analysis does not correlate RoleBindings across separate files or aggregated ClusterRoles.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Kubernetes RBAC YAML manifests offline.")
    parser.add_argument("--input", required=True, help="RBAC YAML file or directory.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    try:
        import yaml
    except ImportError:
        logger.error("PyYAML is required to parse Kubernetes RBAC manifests.")
        return EXIT_INPUT_ERROR

    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR

    files = [target] if target.is_file() else sorted(list(target.rglob("*.yml")) + list(target.rglob("*.yaml")))
    all_findings: list[Finding] = []
    total_objs = 0
    started = utc_now_iso()
    try:
        for fp in files:
            docs = [d for d in yaml.safe_load_all(fp.read_text(encoding="utf-8")) if isinstance(d, dict)]
            rep = audit_rbac_docs(docs, str(fp))
            total_objs += int(rep.metadata.get("rbac_objects_audited", 0))
            all_findings.extend(rep.findings)
        report = ToolReport(
            tool=TOOL_NAME,
            version=TOOL_VERSION,
            mode="passive-offline",
            target=str(target),
            started_at=started,
            finished_at=utc_now_iso(),
            findings=all_findings,
            metadata={"files_scanned": len(files), "rbac_objects_audited": total_objs},
            limitations=["Does not resolve Role aggregation labels or cloud-provider IAM bindings."],
        )
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, yaml.YAMLError) as exc:
        logger.error("Invalid YAML: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
