#!/usr/bin/env python3
"""Static security auditor for `docker-compose.yml` files (`yaml.safe_load`).

Checks per service:
- `privileged: true`, `network_mode: host`, `pid: host`, `ipc: host`.
- Docker socket mount (`/var/run/docker.sock`) or sensitive host root mounts (`/`, `/etc`).
- Dangerous `cap_add` (`ALL`, `SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`).
- `security_opt` disabling confinement (`seccomp:unconfined`, `apparmor:unconfined`).
- Missing `no-new-privileges:true` and missing `read_only: true`.
- Unpinned `:latest` or untagged images.
- Published sensitive ports bound to `0.0.0.0` (implicit all interfaces).
- Hardcoded secret-like keys in `environment:` (values strictly redacted!).

Usage example:
    python3 scripts/07_cloud_infra/docker_compose_auditor.py --input docker-compose.yml --format json

Limitations & false-positive notes:
- Requires `PyYAML`.
- Dev-only compose files frequently mount source volumes or bind local ports;
  verify binding interfaces (`127.0.0.1:PORT:PORT`) for local services.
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

TOOL_NAME = "docker_compose_auditor"
TOOL_VERSION = "0.1.0"

DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_OVERRIDE"}
SENSITIVE_PORTS = {22, 2375, 3306, 5432, 6379, 9200, 27017}
SECRET_KEY_RE = re.compile(r"(PASSWORD|PASSWD|SECRET|API_?KEY|PRIVATE_?KEY|TOKEN)", re.IGNORECASE)


def audit_compose(data: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    services = data.get("services")
    if not isinstance(services, dict):
        raise ValueError("Compose YAML must contain a 'services' mapping.")

    findings: list[Finding] = []
    for svc_name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        loc = f"{target} [service:{svc_name}]"

        if svc.get("privileged") is True:
            findings.append(
                Finding(
                    rule_id="COMPOSE-PRIVILEGED",
                    title=f"Service '{svc_name}' runs with privileged: true",
                    severity="critical",
                    status="verified",
                    target=loc,
                    description="Privileged containers gain near-total host access.",
                    remediation="Remove `privileged: true` and use least-privilege capabilities.",
                    cwe="CWE-250",
                    confidence="high",
                )
            )

        for mode_key in ("network_mode", "pid", "ipc"):
            if str(svc.get(mode_key, "")).lower() == "host":
                findings.append(
                    Finding(
                        rule_id=f"COMPOSE-{mode_key.upper()}-HOST",
                        title=f"Service '{svc_name}' shares host namespace ({mode_key}: host)",
                        severity="high",
                        status="verified",
                        target=loc,
                        description="Sharing host namespaces weakens container isolation.",
                        remediation=f"Remove `{mode_key}: host` and use dedicated Docker networks.",
                        cwe="CWE-250",
                        confidence="high",
                    )
                )

        if str(svc.get("user", "")).strip() in {"root", "0", "0:0"}:
            findings.append(
                Finding(
                    rule_id="COMPOSE-ROOT-USER",
                    title=f"Service '{svc_name}' explicitly runs as root",
                    severity="medium",
                    status="verified",
                    target=loc,
                    description=f"Observed `user: {svc.get('user')}`.",
                    remediation="Run as a dedicated non-root UID:GID.",
                    cwe="CWE-250",
                    confidence="high",
                )
            )

        for vol in svc.get("volumes") or []:
            src = vol.split(":", 1)[0].strip() if isinstance(vol, str) else str((vol or {}).get("source", ""))
            if "docker.sock" in src:
                findings.append(
                    Finding(
                        rule_id="COMPOSE-DOCKER-SOCKET",
                        title=f"Service '{svc_name}' mounts Docker daemon socket",
                        severity="critical",
                        status="verified",
                        target=loc,
                        description="Mounting `docker.sock` grants effective host-root control.",
                        remediation="Remove the socket mount or place a read-only scoped socket proxy in front.",
                        cwe="CWE-250",
                        confidence="high",
                    )
                )
            elif src in {"/", "/etc", "/root", "/proc", "/sys"}:
                findings.append(
                    Finding(
                        rule_id="COMPOSE-SENSITIVE-MOUNT",
                        title=f"Service '{svc_name}' mounts sensitive host directory '{src}'",
                        severity="high",
                        status="verified",
                        target=loc,
                        description=f"Broad host bind mount `{src}` widens container escape impact.",
                        remediation="Mount only narrow, non-sensitive application directories (prefer `:ro`).",
                        cwe="CWE-732",
                        confidence="high",
                    )
                )

        caps = {str(c).upper() for c in (svc.get("cap_add") or [])}
        bad_caps = sorted(caps & DANGEROUS_CAPS)
        if bad_caps:
            findings.append(
                Finding(
                    rule_id="COMPOSE-DANGEROUS-CAPS",
                    title=f"Service '{svc_name}' adds dangerous capabilities: {bad_caps}",
                    severity="high",
                    status="verified",
                    target=loc,
                    description="Added capabilities expand kernel privilege surface.",
                    remediation="Use `cap_drop: [ALL]` and add only strictly required capabilities.",
                    cwe="CWE-250",
                    confidence="high",
                )
            )

        sec_opts = [str(x).lower() for x in (svc.get("security_opt") or [])]
        for opt in sec_opts:
            if "unconfined" in opt:
                findings.append(
                    Finding(
                        rule_id="COMPOSE-UNCONFINED-SECURITY-OPT",
                        title=f"Service '{svc_name}' disables kernel confinement ({opt})",
                        severity="high",
                        status="verified",
                        target=loc,
                        description="Disabling seccomp/AppArmor removes key syscall defenses.",
                        remediation="Remove `unconfined` and use default or custom restrictive profiles.",
                        cwe="CWE-250",
                        confidence="high",
                    )
                )
        if not any("no-new-privileges:true" in o.replace(" ", "") for o in sec_opts):
            findings.append(
                Finding(
                    rule_id="COMPOSE-NO-NEW-PRIVS-MISSING",
                    title=f"Service '{svc_name}' omits no-new-privileges:true",
                    severity="low",
                    status="verified",
                    target=loc,
                    description="Setting `no-new-privileges:true` blocks setuid/file-cap privilege escalation inside containers.",
                    remediation="Add `security_opt: [\"no-new-privileges:true\"]`.",
                    cwe="CWE-250",
                    confidence="high",
                )
            )

        if svc.get("read_only") is not True:
            findings.append(
                Finding(
                    rule_id="COMPOSE-WRITABLE-ROOTFS",
                    title=f"Service '{svc_name}' does not set read_only: true",
                    severity="info",
                    status="potential",
                    target=loc,
                    description="Read-only root filesystems reduce runtime tampering.",
                    remediation="Set `read_only: true` with explicit `tmpfs` mounts for temporary files.",
                    confidence="medium",
                )
            )

        image = str(svc.get("image", ""))
        if image and "@sha256:" not in image and (":" not in image.split("/")[-1] or image.endswith(":latest")):
            findings.append(
                Finding(
                    rule_id="COMPOSE-UNPINNED-IMAGE",
                    title=f"Service '{svc_name}' uses mutable ':latest' or untagged image '{image}'",
                    severity="medium",
                    status="verified",
                    target=loc,
                    description="Unpinned tags hurt reproducibility and supply-chain integrity.",
                    remediation="Pin an immutable tag or SHA-256 digest.",
                    cwe="CWE-1104",
                    confidence="high",
                )
            )

        for port in svc.get("ports") or []:
            if isinstance(port, str):
                parts = port.split(":")
                if len(parts) == 2:
                    host_ip = "0.0.0.0"
                    host_port = parts[0]
                elif len(parts) == 3:
                    host_ip, host_port = parts[0], parts[1]
                else:
                    continue
                try:
                    hp = int(host_port.split("-")[0])
                except ValueError:
                    continue
                if hp in SENSITIVE_PORTS and host_ip in {"0.0.0.0", "", "::", "[::]"}:
                    findings.append(
                        Finding(
                            rule_id="COMPOSE-EXPOSED-SENSITIVE-PORT",
                            title=f"Service '{svc_name}' publishes sensitive port {hp} on all interfaces",
                            severity="high",
                            status="potential",
                            target=loc,
                            description=f"Port `{port}` exposes DB/admin service beyond loopback.",
                            remediation=f"Bind to loopback (`127.0.0.1:{hp}:{hp}`) or keep internal to a Compose network.",
                            cwe="CWE-284",
                            confidence="high",
                        )
                    )

        env = svc.get("environment") or {}
        env_items: list[tuple[str, str]] = []
        if isinstance(env, dict):
            env_items = [(str(k), str(v)) for k, v in env.items()]
        elif isinstance(env, list):
            for entry in env:
                if isinstance(entry, str) and "=" in entry:
                    ek, ev = entry.split("=", 1)
                    env_items.append((ek.strip(), ev.strip()))
        for ek, ev in env_items:
            if SECRET_KEY_RE.search(ek) and ev and not ev.startswith("${"):
                findings.append(
                    Finding(
                        rule_id="COMPOSE-HARDCODED-ENV-SECRET",
                        title=f"Service '{svc_name}' hardcodes secret-like env var '{ek}'",
                        severity="high",
                        status="potential",
                        target=loc,
                        description="Literal value detected in compose YAML (value strictly redacted).",
                        remediation="Reference external env interpolation (`${VAR}`) or Docker secrets.",
                        cwe="CWE-798",
                        confidence="medium",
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
        metadata={"service_count": len(services)},
        limitations=[
            "Does not resolve `.env` files or merge compose override files.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit docker-compose.yml files offline.")
    parser.add_argument("--input", required=True, help="Path to docker-compose YAML file.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    try:
        import yaml
    except ImportError:
        logger.error("PyYAML is required to parse docker-compose YAML files.")
        return EXIT_INPUT_ERROR

    path = Path(args.input)
    if not path.is_file():
        logger.error("Compose file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Compose root must be a YAML mapping.")
        report = audit_compose(data, str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, yaml.YAMLError) as exc:
        logger.error("Invalid compose YAML: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
