#!/usr/bin/env python3
"""Static security linter for GraphQL Schema Definition Language (`.graphql`/`.gql`) files.

Usage example:
    python3 scripts/04_api_openapi/graphql_sdl_security_linter.py --input schema.graphql --format json

Limitations & false-positive notes:
- Regex/block parser covers common SDL definitions without needing third-party
  GraphQL libraries; resolver-level authorization outside directives is not visible.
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

TOOL_NAME = "graphql_sdl_security_linter"
TOOL_VERSION = "0.1.0"

TYPE_BLOCK_RE = re.compile(r"\btype\s+(?P<name>[A-Za-z_]\w*)(?:[^{]*)\{(?P<body>[^}]*)\}", re.DOTALL)
FIELD_RE = re.compile(r"^\s*(?P<field>[A-Za-z_]\w*)\s*(?:\([^)]*\))?\s*:\s*(?P<rtype>[^@\n]+)(?P<dirs>.*)$")
SENSITIVE_FIELD_RE = re.compile(r"(password|secret|api_?key|private_?key|ssn|credit_?card|cvv|access_?token|refresh_?token|salt|hash)", re.IGNORECASE)
AUTH_DIR_RE = re.compile(r"@(?:auth|requiresAuth|authenticated|hasRole|authorize|permission)\b", re.IGNORECASE)
PRIV_FIELD_RE = re.compile(r"(admin|delete|remove|grant|revoke|promote|impersonate|resetPassword)", re.IGNORECASE)


def lint_sdl(sdl: str, target: str) -> ToolReport:
    started = utc_now_iso()
    cleaned = re.sub(r"#.*", "", sdl)
    findings: list[Finding] = []
    mutation_count = 0
    query_count = 0
    types_seen: list[str] = []

    for match in TYPE_BLOCK_RE.finditer(cleaned):
        type_name = match.group("name")
        types_seen.append(type_name)
        body = match.group("body")

        for raw_line in body.splitlines():
            line = raw_line.strip()
            if not line or line.startswith('"""'):
                continue
            fm = FIELD_RE.match(line)
            if not fm:
                continue
            field_name = fm.group("field")
            rtype = fm.group("rtype").strip()
            dirs = fm.group("dirs")
            loc = f"{target} ({type_name}.{field_name})"
            has_auth = bool(AUTH_DIR_RE.search(dirs))

            if type_name == "Query":
                query_count += 1
            elif type_name == "Mutation":
                mutation_count += 1

            if type_name == "Mutation" and not has_auth:
                sev = "high" if PRIV_FIELD_RE.search(field_name) else "medium"
                findings.append(
                    Finding(
                        rule_id="GQL-MUTATION-NO-AUTH-DIR",
                        title=f"Mutation '{field_name}' lacks schema-level auth directive",
                        severity=sev,
                        status="potential",
                        target=loc,
                        description="No `@auth`/`@hasRole`-style directive is declared on this mutation.",
                        remediation="Confirm resolver enforces authentication & authorization, or declare schema auth directives.",
                        cwe="CWE-862",
                        confidence="low",
                        false_positive_notes="Auth checks implemented purely in resolvers or middleware will not appear in SDL.",
                    )
                )

            if type_name not in {"Query", "Mutation", "Subscription"} and SENSITIVE_FIELD_RE.search(field_name):
                findings.append(
                    Finding(
                        rule_id="GQL-SENSITIVE-TYPE-FIELD",
                        title=f"Potentially sensitive field '{field_name}' exposed on type '{type_name}'",
                        severity="medium",
                        status="potential",
                        target=loc,
                        description="GraphQL type defines a field name matching sensitive data patterns.",
                        remediation="Remove internal credentials/secrets from client-facing GraphQL object types.",
                        cwe="CWE-200",
                        confidence="medium",
                    )
                )

            if type_name == "Query" and rtype.startswith("[") and not re.search(r"\b(?:first|limit|last|take|pageSize)\b", line, re.IGNORECASE):
                findings.append(
                    Finding(
                        rule_id="GQL-UNBOUNDED-LIST-QUERY",
                        title=f"List query '{field_name}: {rtype}' lacks visible pagination argument",
                        severity="low",
                        status="potential",
                        target=loc,
                        description="Unbounded list queries increase resource-exhaustion risk (OWASP API4:2023).",
                        remediation="Enforce relay connections or capped `limit`/`first` arguments server-side.",
                        cwe="CWE-770",
                        confidence="low",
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
        metadata={
            "types_analyzed": types_seen,
            "query_fields": query_count,
            "mutation_fields": mutation_count,
        },
        limitations=[
            "Static SDL inspection cannot verify authorization inside resolver implementations.",
            "Does not parse multi-line field arguments across newlines.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Lint GraphQL SDL schemas for security hygiene.")
    parser.add_argument("--input", required=True, help="Path to .graphql/.gql SDL file.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("SDL file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        report = lint_sdl(path.read_text(encoding="utf-8"), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
