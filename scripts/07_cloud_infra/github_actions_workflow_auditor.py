#!/usr/bin/env python3
"""Static security auditor for GitHub Actions workflow YAML files.

Checks:
- Missing top-level or overly broad `permissions: write-all`.
- Third-party `uses:` references not pinned to a 40-char commit SHA.
- Dangerous `pull_request_target` triggers.
- Untrusted `${{ github.event.* }}` interpolation directly inside `run:` blocks.

Usage example:
    python3 scripts/07_cloud_infra/github_actions_workflow_auditor.py --input .github/workflows/ci.yml --format json

Limitations & false-positive notes:
- Requires `PyYAML` for structured YAML parsing.
- First-party `actions/*` tags are still flagged as `low`/`info` when unpinned;
  balance SHA-pinning overhead with automated updates (e.g., Dependabot).
"""

from __future__ import annotations

import argparse
import re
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

TOOL_NAME = "github_actions_workflow_auditor"
TOOL_VERSION = "0.1.0"

SHA_PIN_RE = re.compile(r"@[0-9a-fA-F]{40}$")
UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|review|discussion|head_commit)\.(?:title|body|message)|github\.head_ref)\b[^}]*\}\}"
)


def audit_workflow(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []

    if "permissions" not in data:
        findings.append(
            Finding(
                rule_id="GHA-MISSING-PERMISSIONS",
                title="Workflow does not declare least-privilege top-level `permissions:`",
                severity="medium",
                status="verified",
                target=target,
                description="Without explicit `permissions:`, repositories may grant broad default GITHUB_TOKEN write scopes.",
                remediation="Set `permissions: contents: read` at the top level and elevate only specific jobs that need write access.",
                cwe="CWE-250",
                confidence="high",
            )
        )
    elif str(data["permissions"]).lower() == "write-all":
        findings.append(
            Finding(
                rule_id="GHA-PERMISSIONS-WRITE-ALL",
                title="Workflow grants `permissions: write-all`",
                severity="high",
                status="verified",
                target=target,
                description="Broad token permissions magnify supply-chain compromise blast radius.",
                remediation="Scope `permissions:` to only the exact required permissions.",
                cwe="CWE-250",
                confidence="high",
            )
        )

    # PyYAML parses bare `on:` as boolean True.
    triggers = data.get("on", data.get(True))
    trigger_names: set[str] = set()
    if isinstance(triggers, str):
        trigger_names.add(triggers)
    elif isinstance(triggers, list):
        trigger_names.update(str(x) for x in triggers)
    elif isinstance(triggers, dict):
        trigger_names.update(str(k) for k in triggers.keys())

    if "pull_request_target" in trigger_names:
        findings.append(
            Finding(
                rule_id="GHA-PULL-REQUEST-TARGET",
                title="Workflow uses privileged `pull_request_target` trigger",
                severity="high",
                status="potential",
                target=target,
                description="`pull_request_target` executes with base-branch secrets/token privileges; checking out fork PR code is unsafe.",
                remediation="Prefer `pull_request` for untrusted forks or isolate privileged steps from untrusted code execution.",
                cwe="CWE-829",
                confidence="high",
            )
        )

    jobs = data.get("jobs") or {}
    if isinstance(jobs, dict):
        for job_name, job in jobs.items():
            if not isinstance(job, dict):
                continue
            steps = job.get("steps") or []
            for idx, step in enumerate(steps, 1):
                if not isinstance(step, dict):
                    continue
                loc = f"{target} [job:{job_name} step#{idx}]"
                uses = step.get("uses")
                if isinstance(uses, str) and not uses.startswith("./") and not uses.startswith("docker://"):
                    if not SHA_PIN_RE.search(uses):
                        is_official = uses.startswith("actions/")
                        findings.append(
                            Finding(
                                rule_id="GHA-UNPINNED-ACTION",
                                title=f"Action '{uses}' is not pinned to a full commit SHA",
                                severity="low" if is_official else "medium",
                                status="verified",
                                target=loc,
                                description="Mutable tags/branches can be silently moved upstream.",
                                remediation="Pin `uses:` to a full 40-character commit SHA with a version comment.",
                                cwe="CWE-829",
                                confidence="high",
                            )
                        )
                run_cmd = step.get("run")
                if isinstance(run_cmd, str) and UNTRUSTED_EXPR_RE.search(run_cmd):
                    findings.append(
                        Finding(
                            rule_id="GHA-EXPRESSION-INJECTION-RISK",
                            title="Untrusted GitHub event expression interpolated inside `run:`",
                            severity="high",
                            status="potential",
                            target=loc,
                            description="Direct `${{ github.event... }}` expansion in shell commands risks script injection.",
                            remediation="Pass untrusted values via `env:` and reference quoted shell variables (`\"$VAR\"`).",
                            cwe="CWE-78",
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
        metadata={"triggers": sorted(trigger_names), "job_count": len(jobs) if isinstance(jobs, dict) else 0},
        limitations=[
            "Does not inspect reusable external workflows or repository-level Actions policy settings.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit GitHub Actions workflow YAML files offline.")
    parser.add_argument("--input", required=True, help="Workflow YAML file or workflows directory.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    try:
        import yaml
    except ImportError:
        logger.error("PyYAML is required to parse GitHub Actions workflow files.")
        return EXIT_INPUT_ERROR

    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR

    files = [target] if target.is_file() else sorted(list(target.glob("*.yml")) + list(target.glob("*.yaml")))
    all_findings: list[Finding] = []
    started = utc_now_iso()
    try:
        for fp in files:
            loaded = yaml.safe_load(fp.read_text(encoding="utf-8"))
            if not isinstance(loaded, dict):
                raise ValueError(f"Workflow {fp} root must be a YAML mapping.")
            all_findings.extend(audit_workflow(loaded, str(fp)).findings)
        report = ToolReport(
            tool=TOOL_NAME,
            version=TOOL_VERSION,
            mode="passive-offline",
            target=str(target),
            started_at=started,
            finished_at=utc_now_iso(),
            findings=all_findings,
            metadata={"workflows_scanned": len(files)},
            limitations=["Does not evaluate repository-level default GITHUB_TOKEN settings."],
        )
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, yaml.YAMLError) as exc:
        logger.error("Invalid workflow YAML: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
