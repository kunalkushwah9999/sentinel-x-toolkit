#!/usr/bin/env python3
"""Audit Kubernetes workload manifests against Pod Security Standards (Baseline & Restricted).

Handles multi-document YAML containing `Pod`, `Deployment`, `StatefulSet`,
`DaemonSet`, `ReplicaSet`, `Job`, and `CronJob`. Checks:
- Host namespaces (`hostNetwork`, `hostPID`, `hostIPC`), `hostPort`, `hostPath`.
- `privileged`, `allowPrivilegeEscalation`, dangerous Linux capabilities.
- `runAsNonRoot`, `runAsUser: 0`, `readOnlyRootFilesystem`, `seccompProfile`.
- `automountServiceAccountToken`, missing resource limits, `:latest`/untagged images.

Usage example:
    python3 scripts/07_cloud_infra/k8s_pod_security_auditor.py --input deploy.yaml --format json

Limitations & false-positive notes:
- Requires `PyYAML`.
- Does not render Helm templates or Kustomize overlays automatically.
- Namespace-level Pod Security Admission labels or admission controllers may enforce
  defaults not shown inside individual manifests.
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

TOOL_NAME = "k8s_pod_security_auditor"
TOOL_VERSION = "0.1.0"

DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_OVERRIDE", "SYS_RAWIO", "NET_RAW"}


def _extract_pod_spec(doc: dict[str, Any]) -> dict[str, Any] | None:
    kind = str(doc.get("kind", ""))
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return None
    if kind == "Pod":
        return spec
    if kind in {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"}:
        tmpl = (spec.get("template") or {}).get("spec")
        return tmpl if isinstance(tmpl, dict) else None
    if kind == "CronJob":
        tmpl = (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec")
        return tmpl if isinstance(tmpl, dict) else None
    return None


def audit_k8s_documents(docs: list[dict[str, Any]], source_label: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    workloads = 0

    for idx, doc in enumerate(docs, 1):
        if not isinstance(doc, dict):
            continue
        pod_spec = _extract_pod_spec(doc)
        if pod_spec is None:
            continue
        workloads += 1
        kind = str(doc.get("kind", "Workload"))
        name = str(((doc.get("metadata") or {}).get("name")) or f"doc-{idx}")
        ns = str(((doc.get("metadata") or {}).get("namespace")) or "default")
        w_target = f"{source_label} [{kind} {ns}/{name}]"

        for flag, sev, title in (
            ("hostNetwork", "high", "Pod uses hostNetwork"),
            ("hostPID", "high", "Pod uses hostPID"),
            ("hostIPC", "high", "Pod uses hostIPC"),
        ):
            if pod_spec.get(flag) is True:
                findings.append(
                    Finding(
                        rule_id=f"K8S-{flag.upper()}",
                        title=title,
                        severity=sev,
                        status="verified",
                        target=w_target,
                        description=f"`{flag}: true` breaks isolation between pod and host node (PSS Baseline violation).",
                        remediation=f"Set `{flag}: false` or omit it.",
                        cwe="CWE-250",
                        confidence="high",
                    )
                )

        if pod_spec.get("automountServiceAccountToken") is not False:
            findings.append(
                Finding(
                    rule_id="K8S-AUTOMOUNT-SA-TOKEN",
                    title="ServiceAccount token is automounted by default",
                    severity="low",
                    status="potential",
                    target=w_target,
                    description="Pods that do not call the Kubernetes API should disable automatic token mounting.",
                    remediation="Set `automountServiceAccountToken: false` on pods or service accounts when API access is unneeded.",
                    cwe="CWE-250",
                    confidence="medium",
                )
            )

        for vol in pod_spec.get("volumes") or []:
            if isinstance(vol, dict) and "hostPath" in vol:
                hp = (vol.get("hostPath") or {}).get("path", "")
                findings.append(
                    Finding(
                        rule_id="K8S-HOSTPATH-VOLUME",
                        title="Pod mounts host filesystem via hostPath",
                        severity="high",
                        status="verified",
                        target=w_target,
                        description=f"hostPath volume `{vol.get('name', '?')}` mounts `{hp}` (PSS Baseline violation).",
                        remediation="Use PVCs, ConfigMaps, Secrets, or emptyDir instead of hostPath.",
                        cwe="CWE-250",
                        confidence="high",
                    )
                )

        pod_sc = pod_spec.get("securityContext") or {}
        pod_seccomp = ((pod_sc.get("seccompProfile") or {}).get("type")) if isinstance(pod_sc, dict) else None
        pod_non_root = pod_sc.get("runAsNonRoot") if isinstance(pod_sc, dict) else None
        if isinstance(pod_sc, dict) and pod_sc.get("runAsUser") == 0:
            findings.append(
                Finding(
                    rule_id="K8S-POD-RUN-AS-ROOT",
                    title="Pod securityContext sets runAsUser: 0 (root)",
                    severity="high",
                    status="verified",
                    target=w_target,
                    description="Running pod processes as UID 0 expands container-escape impact.",
                    remediation="Set `runAsNonRoot: true` and a non-zero `runAsUser`.",
                    cwe="CWE-250",
                    confidence="high",
                )
            )

        for list_key in ("initContainers", "containers"):
            for ctr in pod_spec.get(list_key) or []:
                if not isinstance(ctr, dict):
                    continue
                c_name = str(ctr.get("name", "?"))
                c_target = f"{w_target}/{c_name}"
                sc = ctr.get("securityContext") or {}
                if not isinstance(sc, dict):
                    sc = {}

                if sc.get("privileged") is True:
                    findings.append(
                        Finding(
                            rule_id="K8S-PRIVILEGED-CONTAINER",
                            title=f"Container '{c_name}' runs in privileged mode",
                            severity="critical",
                            status="verified",
                            target=c_target,
                            description="Privileged containers gain near-total host access (PSS Baseline violation).",
                            remediation="Set `privileged: false` and grant only specific minimal capabilities if ever required.",
                            cwe="CWE-250",
                            confidence="high",
                        )
                    )

                if sc.get("allowPrivilegeEscalation") is not False:
                    findings.append(
                        Finding(
                            rule_id="K8S-ALLOW-PRIV-ESCALATION",
                            title=f"Container '{c_name}' does not disable allowPrivilegeEscalation",
                            severity="medium",
                            status="verified",
                            target=c_target,
                            description="PSS Restricted requires `allowPrivilegeEscalation: false`.",
                            remediation="Set `securityContext.allowPrivilegeEscalation: false`.",
                            cwe="CWE-250",
                            confidence="high",
                        )
                    )

                if sc.get("runAsUser") == 0:
                    findings.append(
                        Finding(
                            rule_id="K8S-RUN-AS-ROOT",
                            title=f"Container '{c_name}' explicitly runs as UID 0",
                            severity="high",
                            status="verified",
                            target=c_target,
                            description="Explicit `runAsUser: 0` violates least privilege.",
                            remediation="Use a non-zero UID and `runAsNonRoot: true`.",
                            cwe="CWE-250",
                            confidence="high",
                        )
                    )
                elif sc.get("runAsNonRoot") is not True and pod_non_root is not True:
                    findings.append(
                        Finding(
                            rule_id="K8S-MISSING-RUN-AS-NON-ROOT",
                            title=f"Container '{c_name}' lacks runAsNonRoot: true",
                            severity="medium",
                            status="potential",
                            target=c_target,
                            description="PSS Restricted requires `runAsNonRoot: true` at pod or container level.",
                            remediation="Set `runAsNonRoot: true` and verify the image runs as a non-root UID.",
                            cwe="CWE-250",
                            confidence="high",
                        )
                    )

                if sc.get("readOnlyRootFilesystem") is not True:
                    findings.append(
                        Finding(
                            rule_id="K8S-WRITABLE-ROOTFS",
                            title=f"Container '{c_name}' does not enforce readOnlyRootFilesystem",
                            severity="low",
                            status="potential",
                            target=c_target,
                            description="Immutable root filesystems limit runtime tampering and persistence.",
                            remediation="Set `readOnlyRootFilesystem: true` and mount `emptyDir` for writable temp dirs.",
                            cwe="CWE-732",
                            confidence="medium",
                        )
                    )

                caps = sc.get("capabilities") or {}
                if isinstance(caps, dict):
                    added = {str(c).upper() for c in (caps.get("add") or [])}
                    bad_added = sorted(added & DANGEROUS_CAPS)
                    if bad_added:
                        findings.append(
                            Finding(
                                rule_id="K8S-DANGEROUS-CAPS",
                                title=f"Container '{c_name}' adds dangerous Linux capabilities: {bad_added}",
                                severity="high",
                                status="verified",
                                target=c_target,
                                description="Adding privileged capabilities weakens container isolation.",
                                remediation="Drop ALL capabilities and avoid adding privileged caps.",
                                cwe="CWE-250",
                                confidence="high",
                            )
                        )
                    dropped = {str(c).upper() for c in (caps.get("drop") or [])}
                    if "ALL" not in dropped:
                        findings.append(
                            Finding(
                                rule_id="K8S-CAPS-NOT-DROPPED",
                                title=f"Container '{c_name}' does not drop ALL capabilities",
                                severity="low",
                                status="verified",
                                target=c_target,
                                description="PSS Restricted recommends `capabilities.drop: [\"ALL\"]`.",
                                remediation="Add `drop: [\"ALL\"]` under `securityContext.capabilities`.",
                                cwe="CWE-250",
                                confidence="high",
                            )
                        )

                ctr_seccomp = ((sc.get("seccompProfile") or {}).get("type")) if isinstance(sc.get("seccompProfile"), dict) else None
                eff_seccomp = ctr_seccomp or pod_seccomp
                if eff_seccomp not in {"RuntimeDefault", "Localhost"}:
                    findings.append(
                        Finding(
                            rule_id="K8S-MISSING-SECCOMP",
                            title=f"Container '{c_name}' lacks RuntimeDefault/Localhost seccompProfile",
                            severity="low",
                            status="verified",
                            target=c_target,
                            description="PSS Restricted requires `seccompProfile.type` of `RuntimeDefault` or `Localhost`.",
                            remediation="Set `seccompProfile: { type: RuntimeDefault }` at pod or container level.",
                            cwe="CWE-250",
                            confidence="high",
                        )
                    )

                for port in ctr.get("ports") or []:
                    if isinstance(port, dict) and port.get("hostPort"):
                        findings.append(
                            Finding(
                                rule_id="K8S-HOST-PORT",
                                title=f"Container '{c_name}' binds hostPort {port['hostPort']}",
                                severity="medium",
                                status="verified",
                                target=c_target,
                                description="hostPort exposes container directly on node network interface (PSS Baseline warning).",
                                remediation="Expose traffic through a Kubernetes Service/Ingress instead.",
                                cwe="CWE-250",
                                confidence="high",
                            )
                        )

                resources = ctr.get("resources") or {}
                if not isinstance(resources, dict) or not resources.get("limits"):
                    findings.append(
                        Finding(
                            rule_id="K8S-NO-RESOURCE-LIMITS",
                            title=f"Container '{c_name}' omits CPU/memory resource limits",
                            severity="low",
                            status="verified",
                            target=c_target,
                            description="Missing resource limits allow runaway workloads to starve cluster nodes.",
                            remediation="Configure `resources.requests` and `resources.limits`.",
                            cwe="CWE-770",
                            confidence="high",
                        )
                    )

                image = str(ctr.get("image", ""))
                if image and "@sha256:" not in image and (":" not in image.split("/")[-1] or image.endswith(":latest")):
                    findings.append(
                        Finding(
                            rule_id="K8S-IMAGE-LATEST",
                            title=f"Container '{c_name}' uses unpinned/latest image '{image}'",
                            severity="medium",
                            status="verified",
                            target=c_target,
                            description="Mutable tags compromise build reproducibility and rollback integrity.",
                            remediation="Pin images to immutable version tags and SHA-256 digests.",
                            cwe="CWE-1104",
                            confidence="high",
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
        metadata={"documents_parsed": len(docs), "workloads_audited": workloads},
        limitations=[
            "Static YAML review only; does not evaluate runtime Pod Security Admission webhooks or Helm values.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit Kubernetes workload YAML against Pod Security Standards.")
    parser.add_argument("--input", required=True, help="Kubernetes YAML file or directory.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    try:
        import yaml
    except ImportError:
        logger.error("PyYAML is required to parse Kubernetes YAML manifests.")
        return EXIT_INPUT_ERROR

    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR

    files = [target] if target.is_file() else sorted(list(target.rglob("*.yml")) + list(target.rglob("*.yaml")))
    all_findings: list[Finding] = []
    total_workloads = 0
    started = utc_now_iso()
    try:
        for fp in files:
            docs = [d for d in yaml.safe_load_all(fp.read_text(encoding="utf-8")) if isinstance(d, dict)]
            rep = audit_k8s_documents(docs, str(fp))
            total_workloads += int(rep.metadata.get("workloads_audited", 0))
            all_findings.extend(rep.findings)
        report = ToolReport(
            tool=TOOL_NAME,
            version=TOOL_VERSION,
            mode="passive-offline",
            target=str(target),
            started_at=started,
            finished_at=utc_now_iso(),
            findings=all_findings,
            metadata={"files_scanned": len(files), "workloads_audited": total_workloads},
            limitations=["Does not render Helm charts or Kustomize overlays."],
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
