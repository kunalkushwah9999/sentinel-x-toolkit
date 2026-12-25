#!/usr/bin/env python3
"""Static security linter for Dockerfiles.

Usage example:
    python3 scripts/07_cloud_infra/dockerfile_security_linter.py --input Dockerfile --format json

Limitations & false-positive notes:
- Static line-based parsing does not evaluate build-time ARG overrides or runtime
  Kubernetes/Compose securityContext settings (`runAsNonRoot: true`, etc.).
- Base image vulnerabilities (CVEs) are not checked offline.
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

TOOL_NAME = "dockerfile_security_linter"
TOOL_VERSION = "0.1.0"

SECRET_KEY_RE = re.compile(r"(PASSWORD|PASSWD|SECRET|API_?KEY|PRIVATE_?KEY|TOKEN|AWS_SECRET)", re.IGNORECASE)
PIPE_SHELL_RE = re.compile(r"\b(?:curl|wget)\b.*\|\s*(?:sh|bash|ash)\b", re.IGNORECASE)


def _join_continuations(text: str) -> list[tuple[int, str]]:
    logical: list[tuple[int, str]] = []
    buf = ""
    start_line = 1
    for idx, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not buf:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = idx
        if stripped.endswith("\\"):
            buf += stripped[:-1].strip() + " "
        else:
            buf += stripped
            logical.append((start_line, buf.strip()))
            buf = ""
    if buf:
        logical.append((start_line, buf.strip()))
    return logical


def lint_dockerfile(text: str, target: str) -> ToolReport:
    started = utc_now_iso()
    instructions = _join_continuations(text)
    findings: list[Finding] = []
    final_user: str | None = None
    has_healthcheck = False
    stage_count = 0

    for line_no, stmt in instructions:
        parts = stmt.split(None, 1)
        instr = parts[0].upper()
        arg = parts[1].strip() if len(parts) > 1 else ""
        loc = f"{target}:{line_no}"

        if instr == "FROM":
            stage_count += 1
            final_user = None  # Reset user context on new stage
            img_token = arg.split()
            image = next((t for t in img_token if not t.startswith("--")), "")
            if image.lower() != "scratch" and "@sha256:" not in image:
                if ":" not in image.split("/")[-1] or image.endswith(":latest"):
                    findings.append(
                        Finding(
                            rule_id="DOCKER-UNPINNED-LATEST",
                            title="Base image uses implicit or ':latest' tag",
                            severity="medium",
                            status="verified",
                            target=loc,
                            description=f"FROM `{image}` is mutable and hinders reproducible builds.",
                            remediation="Pin base images to an explicit version tag and preferably a SHA-256 digest.",
                            cwe="CWE-1104",
                            confidence="high",
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            rule_id="DOCKER-NO-IMAGE-DIGEST",
                            title="Base image tag is not pinned by SHA-256 digest",
                            severity="info",
                            status="verified",
                            target=loc,
                            description=f"FROM `{image}` relies on a mutable tag without `@sha256:...`.",
                            remediation="Pin production base images to immutable digests (automated via Renovate/Dependabot).",
                            cwe="CWE-829",
                            confidence="medium",
                        )
                    )

        elif instr == "USER":
            final_user = arg.split()[0] if arg else ""
            if final_user in {"root", "0", "0:0"}:
                findings.append(
                    Finding(
                        rule_id="DOCKER-ROOT-USER",
                        title="Container explicitly runs as root",
                        severity="medium",
                        status="verified",
                        target=loc,
                        description=f"`USER {final_user}` runs processes with root UID inside the container.",
                        remediation="Switch to a dedicated non-root user before the final CMD/ENTRYPOINT.",
                        cwe="CWE-250",
                        confidence="high",
                        false_positive_notes="Intermediate build stages may run as root if the final stage drops privileges.",
                    )
                )

        elif instr == "HEALTHCHECK":
            has_healthcheck = True

        elif instr == "ADD":
            src = arg.split()[0] if arg else ""
            if src.lower().startswith(("http://", "https://", "ftp://")):
                findings.append(
                    Finding(
                        rule_id="DOCKER-ADD-REMOTE-URL",
                        title="ADD fetches remote URL without integrity check",
                        severity="medium",
                        status="verified",
                        target=loc,
                        description=f"`ADD {src}` downloads remote artifacts without checksum verification.",
                        remediation="Prefer `COPY` for local files or `curl`/`wget` with checksum verification and cleanup.",
                        cwe="CWE-494",
                        confidence="high",
                    )
                )
            else:
                findings.append(
                    Finding(
                        rule_id="DOCKER-PREFER-COPY",
                        title="Prefer COPY over ADD for local files",
                        severity="info",
                        status="potential",
                        target=loc,
                        description="ADD implicitly extracts archives; COPY is explicit and safer.",
                        remediation="Replace `ADD` with `COPY` unless archive auto-extraction is intentional.",
                        cwe="CWE-16",
                        confidence="medium",
                    )
                )

        elif instr in {"ENV", "ARG"}:
            # Split key=value or key value pairs without emitting secret values!
            key_candidate = re.split(r"[\s=]+", arg, maxsplit=1)[0]
            if SECRET_KEY_RE.search(key_candidate):
                findings.append(
                    Finding(
                        rule_id="DOCKER-SECRET-ENV-ARG",
                        title=f"Sensitive-looking key '{key_candidate}' in {instr}",
                        severity="high",
                        status="potential",
                        target=loc,
                        description=f"{instr} values are persisted in image metadata/history (value intentionally redacted).",
                        remediation="Inject secrets at runtime via secret managers or BuildKit `--mount=type=secret`.",
                        cwe="CWE-798",
                        confidence="medium",
                        false_positive_notes="May be a non-secret placeholder or public config key name.",
                    )
                )

        elif instr == "RUN":
            if PIPE_SHELL_RE.search(arg):
                findings.append(
                    Finding(
                        rule_id="DOCKER-CURL-PIPE-SHELL",
                        title="Remote script piped directly to shell in RUN",
                        severity="high",
                        status="verified",
                        target=loc,
                        description="Piping downloaded scripts directly into a shell skips integrity verification.",
                        remediation="Download the script, verify its SHA-256 checksum or GPG signature, then execute.",
                        cwe="CWE-494",
                        confidence="high",
                    )
                )
            if re.search(r"\bsudo\b", arg):
                findings.append(
                    Finding(
                        rule_id="DOCKER-SUDO-USAGE",
                        title="sudo used inside Dockerfile RUN instruction",
                        severity="low",
                        status="verified",
                        target=loc,
                        description="Installing/using sudo increases image attack surface and encourages privilege escalation habits.",
                        remediation="Execute privileged build steps before switching to the non-root USER.",
                        cwe="CWE-250",
                        confidence="medium",
                    )
                )
            if re.search(r"chmod\s+(?:-R\s+)?777\b", arg):
                findings.append(
                    Finding(
                        rule_id="DOCKER-CHMOD-777",
                        title="World-writable permissions (chmod 777) set",
                        severity="medium",
                        status="verified",
                        target=loc,
                        description="Overly permissive file modes allow arbitrary modification by unprivileged users.",
                        remediation="Grant least-privilege ownership (`chown`) and minimal permissions (e.g., 750/640).",
                        cwe="CWE-732",
                        confidence="high",
                    )
                )

        elif instr == "EXPOSE":
            for port_tok in arg.split():
                port_num = port_tok.split("/")[0]
                if port_num == "22":
                    findings.append(
                        Finding(
                            rule_id="DOCKER-EXPOSE-SSH",
                            title="Container exposes SSH port 22",
                            severity="low",
                            status="verified",
                            target=loc,
                            description="Running SSH inside application containers widens attack surface.",
                            remediation="Use orchestrator exec/logging tools rather than running sshd inside containers.",
                            cwe="CWE-16",
                            confidence="high",
                        )
                    )

    if stage_count > 0 and final_user is None:
        findings.append(
            Finding(
                rule_id="DOCKER-NO-USER",
                title="Final build stage does not declare a non-root USER",
                severity="medium",
                status="potential",
                target=target,
                description="Without a `USER` directive, containers default to UID 0 (root) unless overridden at runtime.",
                remediation="Create and switch to a dedicated non-root user in the final stage.",
                cwe="CWE-250",
                confidence="high",
                false_positive_notes="Orchestrators (e.g., Kubernetes `runAsNonRoot`) or distroless nonroot tags may set a non-root UID externally.",
            )
        )

    if stage_count > 0 and not has_healthcheck:
        findings.append(
            Finding(
                rule_id="DOCKER-NO-HEALTHCHECK",
                title="No HEALTHCHECK directive defined",
                severity="info",
                status="potential",
                target=target,
                description="HEALTHCHECK helps detect hung or degraded containers.",
                remediation="Define a lightweight `HEALTHCHECK` (or rely on Kubernetes readiness/liveness probes).",
                confidence="low",
                false_positive_notes="Not required when orchestrator-level probes are configured.",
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
        metadata={"instruction_count": len(instructions), "stage_count": stage_count, "final_user": final_user},
        limitations=[
            "Does not scan OS packages or language dependencies inside the base image.",
            "Does not inspect runtime container orchestration manifests.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static security linter for Dockerfiles.")
    parser.add_argument("--input", required=True, help="Path to Dockerfile.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Dockerfile not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        report = lint_dockerfile(path.read_text(encoding="utf-8"), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
