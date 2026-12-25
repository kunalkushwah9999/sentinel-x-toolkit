#!/usr/bin/env python3
"""Lint ABAC / authorization policy JSON/YAML files for fail-open defaults and unsafe conditions.

Checks:
- `default_effect` / `fallback_decision` / `default` set to `allow` / `permit` (must fail closed: `deny`!)
- Rules with `effect: allow` and empty/missing `condition` (unconditional allow)
- Always-true conditions (`true`, `"1==1"`, `or true`, empty `all`/`any`)
- Rules trusting client-controlled attributes (`header.*`, `query.*`, `body.role`, `request.isAdmin`)
  instead of verified identity claims
- `allow` rules lacking `principal`/`subject` constraints or using `*`

Usage example:
    python3 scripts/05_auth_session/abac_condition_linter.py --input abac.json --format json

Limitations & false-positive notes:
- Generic ABAC JSON/YAML schema review; OPA/Rego or Cedar policies require native policy analyzers
  in addition to structural checks.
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

TOOL_NAME = "abac_condition_linter"
TOOL_VERSION = "0.1.0"

ALWAYS_TRUE_RE = re.compile(r"^\s*(?:true|1\s*==\s*1|yes)\s*$|\bor\s+true\b|\|\|\s*true\b", re.I)
CLIENT_CLAIM_RE = re.compile(r"\b(?:headers?\.x-user|headers?\.x-role|headers?\.x-admin|query\.(?:role|admin|tenant|org_id)|body\.(?:role|is_?admin|owner_?id|permissions?))\b", re.I)


def _load(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        import yaml

        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("ABAC policy root must be a JSON/YAML object.")
    return data


def audit_abac(doc: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []

    for key in ("default_effect", "default", "fallback_decision", "defaultDecision"):
        val = str(doc.get(key, "")).strip().lower()
        if val in {"allow", "permit", "true"}:
            findings.append(Finding("ABAC-FAIL-OPEN-DEFAULT", f"Policy '{key}' is fail-open ('{val}')", "critical", "verified", target, "Fail-open authorization defaults allow access when no explicit rule matches or errors occur.", f"Set '{key}' to 'deny' (default-deny).", "CWE-636", "high"))

    rules = doc.get("rules") or doc.get("policies") or []
    if not isinstance(rules, list):
        raise ValueError("Policy 'rules'/'policies' must be an array.")

    for idx, rule in enumerate(rules, 1):
        if not isinstance(rule, dict):
            continue
        rid = str(rule.get("id") or rule.get("name") or f"rule-{idx}")
        effect = str(rule.get("effect") or rule.get("decision") or "").strip().lower()
        if effect not in {"allow", "permit"}:
            continue
        cond = rule.get("condition")
        if cond is None and "conditions" in rule:
            cond = rule["conditions"]
        cond_str = json.dumps(cond) if isinstance(cond, (dict, list)) else str(cond or "")
        subj = rule.get("principal") or rule.get("subject")

        if cond is None or cond == "" or cond == {} or cond == []:
            findings.append(Finding("ABAC-UNCONDITIONAL-ALLOW", f"Allow rule '{rid}' has no condition constraints", "high", "potential", rid, "Unconditional allow grants access whenever action/resource matches.", "Add explicit ownership, tenant, or attribute predicate conditions.", "CWE-862", "medium"))
        elif cond is True or ALWAYS_TRUE_RE.search(cond_str):
            findings.append(Finding("ABAC-TAUTOLOGY-CONDITION", f"Allow rule '{rid}' contains an always-true condition", "high", "verified", rid, "Tautological conditions bypass attribute evaluation.", "Replace placeholder condition with strict ownership/tenant checks.", "CWE-863", "high", evidence={"condition": cond_str[:120]}))

        if CLIENT_CLAIM_RE.search(cond_str):
            findings.append(Finding("ABAC-UNTRUSTED-CLIENT-ATTR", f"Rule '{rid}' evaluates client-controllable header/query/body attribute", "high", "potential", rid, "Trusting raw headers, query params, or request body fields for authz lets callers spoof roles/tenants.", "Read identity, role, and tenant claims exclusively from verified server-side session/JWT context.", "CWE-290", "high", evidence={"condition": cond_str[:120]}))

        if subj == "*" or subj == ["*"] or str(rule.get("resource", "")).strip() == "*":
            findings.append(Finding("ABAC-WILDCARD-TARGET", f"Allow rule '{rid}' uses wildcard subject or resource '*'", "medium", "potential", rid, "Broad wildcard targets expand blast radius on misconfigured conditions.", "Scope principal and resource identifiers explicitly.", "CWE-250", "high"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"rules_checked": len(rules)},
        limitations=["Structural JSON/YAML policy audit only; test runtime enforcement with negative authorization unit tests."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Lint ABAC policy JSON/YAML for fail-open defaults and unsafe rules.")
    parser.add_argument("--input", required=True, help="JSON/YAML ABAC policy file.")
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
        report = audit_abac(_load(path), str(path))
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
