#!/usr/bin/env python3
"""Audit RBAC role-permission JSON/YAML matrices for wildcard grants and privilege risks.

Supports:
- `{"roles": {"viewer": ["items:read"], "support": ["*"]}}`
- `{"roles": [{"name": "admin", "permissions": ["*:*"], "inherits": ["user"]}]}`

Checks:
- Wildcard permissions (`*`, `*:*`, `admin:*`, `users:*`)
- Sensitive permissions (`iam:write`, `roles:manage`, `billing:refund`, `users:delete`, `impersonate`, `secrets:read`)
  assigned to non-admin roles
- Over-privileged inheritance cycles or roles inheriting from `*`/unknown roles
- Segregation-of-duties (SoD) conflicts (e.g., same role holding both `create` and `approve` on payments/deploys)

Usage example:
    python3 scripts/05_auth_session/rbac_policy_matrix_auditor.py --input rbac.json --format json

Limitations & false-positive notes:
- Static policy audit only; runtime attribute checks or resource-scope conditions are not modeled.
"""

from __future__ import annotations

import argparse
import json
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

TOOL_NAME = "rbac_policy_matrix_auditor"
TOOL_VERSION = "0.1.0"

ADMIN_ROLE_RE = re.compile(r"(?:^|_|-)(?:admin|superadmin|root|owner|security_admin)(?:$|_|-)", re.I)
SENSITIVE_PERM_RE = re.compile(r"(?:impersonat|grant|role|perm|secret|credential|billing:refund|users?:delete|audit:delete|policy:write|iam:)", re.I)
SOD_PAIRS = [
    ("create", "approve"),
    ("write", "approve"),
    ("request", "approve"),
    ("deploy", "approve"),
    ("author", "publish"),
]


def _load(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        import yaml

        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("RBAC policy JSON/YAML root must be an object.")
    return data


def _normalize_roles(doc: dict[str, Any]) -> dict[str, dict[str, list[str]]]:
    raw = doc.get("roles")
    roles: dict[str, dict[str, list[str]]] = {}
    if isinstance(raw, dict):
        for rname, val in raw.items():
            if isinstance(val, list):
                roles[str(rname)] = {"permissions": [str(p) for p in val], "inherits": []}
            elif isinstance(val, dict):
                roles[str(rname)] = {
                    "permissions": [str(p) for p in (val.get("permissions") or [])],
                    "inherits": [str(i) for i in (val.get("inherits") or [])],
                }
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict) and item.get("name"):
                roles[str(item["name"])] = {
                    "permissions": [str(p) for p in (item.get("permissions") or [])],
                    "inherits": [str(i) for i in (item.get("inherits") or [])],
                }
    else:
        raise ValueError("Policy must contain a 'roles' object or array.")
    return roles


def _effective_perms(role: str, roles: dict[str, dict[str, list[str]]], visiting: set[str] | None = None) -> tuple[set[str], bool]:
    seen = set() if visiting is None else set(visiting)
    if role in seen:
        return set(), True
    seen.add(role)
    rdef = roles.get(role) or {"permissions": [], "inherits": []}
    perms = set(rdef["permissions"])
    has_cycle = False
    for parent in rdef["inherits"]:
        pp, cyc = _effective_perms(parent, roles, seen)
        perms.update(pp)
        has_cycle = has_cycle or cyc
    return perms, has_cycle


def audit_rbac(doc: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    roles = _normalize_roles(doc)
    findings: list[Finding] = []

    for rname, rdef in sorted(roles.items()):
        is_admin = bool(ADMIN_ROLE_RE.search(rname))
        perms, has_cycle = _effective_perms(rname, roles)
        if has_cycle:
            findings.append(Finding("RBAC-INHERITANCE-CYCLE", f"Role '{rname}' participates in an inheritance cycle", "medium", "verified", f"role:{rname}", "Cyclic inheritance obscures effective privilege resolution.", "Convert role hierarchy to a strict DAG.", "CWE-269", "high"))
        for parent in rdef["inherits"]:
            if parent not in roles:
                findings.append(Finding("RBAC-UNKNOWN-PARENT-ROLE", f"Role '{rname}' inherits from undefined role '{parent}'", "low", "verified", f"role:{rname}", "Dangling role references may cause drift or fail-open behavior.", "Remove or define the referenced parent role.", "CWE-276", "high"))

        for perm in sorted(perms):
            if perm in {"*", "*:*", "all"}:
                findings.append(Finding("RBAC-FULL-WILDCARD", f"Role '{rname}' holds full wildcard permission '{perm}'", "critical" if not is_admin else "medium", "verified", f"role:{rname}", "Unscoped wildcard bypasses least-privilege boundaries.", "Enumerate explicit resource:action permissions.", "CWE-250", "high", evidence={"permission": perm, "is_admin_name": is_admin}))
            elif "*" in perm:
                findings.append(Finding("RBAC-SCOPED-WILDCARD", f"Role '{rname}' holds wildcard permission '{perm}'", "high" if not is_admin else "low", "verified", f"role:{rname}", "Partial wildcards automatically inherit future sensitive actions.", "Replace wildcard with explicit action grants.", "CWE-250", "high", evidence={"permission": perm}))
            elif not is_admin and SENSITIVE_PERM_RE.search(perm):
                findings.append(Finding("RBAC-SENSITIVE-NONADMIN-PERM", f"Non-admin role '{rname}' granted sensitive permission '{perm}'", "high", "potential", f"role:{rname}", "High-privilege action assigned to a role not named as privileged/admin.", "Verify business justification and consider step-up MFA or separation of duties.", "CWE-269", "medium", evidence={"permission": perm}))

        # SoD conflict detection grouped by resource prefix (e.g., payments:create + payments:approve)
        by_res: dict[str, set[str]] = {}
        for p in perms:
            if ":" in p:
                res, act = p.split(":", 1)
                by_res.setdefault(res.lower(), set()).add(act.lower())
        for res, acts in sorted(by_res.items()):
            for a, b in SOD_PAIRS:
                if a in acts and b in acts and not is_admin:
                    findings.append(Finding("RBAC-SOD-CONFLICT", f"Role '{rname}' combines '{res}:{a}' and '{res}:{b}'", "medium", "potential", f"role:{rname}", "Combining maker and checker permissions violates Segregation of Duties.", "Split creation/request and approval permissions into distinct roles.", "CWE-269", "medium", evidence={"resource": res, "actions": [a, b]}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"roles_audited": len(roles)},
        limitations=["Relies on role naming heuristics and explicit permission strings; verify resource-scope filters separately."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit RBAC role-permission matrices offline.")
    parser.add_argument("--input", required=True, help="JSON/YAML RBAC policy file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = audit_rbac(_load(path), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, ImportError, json.JSONDecodeError) as exc:
        logger.error("Invalid input: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
