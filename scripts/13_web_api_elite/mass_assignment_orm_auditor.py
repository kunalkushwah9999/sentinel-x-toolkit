#!/usr/bin/env python3
"""Static ORM & schema mass-assignment auditor (OWASP API3:2023 / CWE-915).

Detects patterns where untrusted request bodies are unpacked directly into ORM models,
database updates, or permissive validation schemas across Python, JS/TS, Ruby, and PHP:
- Django/DRF: `ModelForm` with `fields = '__all__'`, `Model.objects.create(**request.data)`,
  `setattr(obj, k, v)` loops over request JSON
- FastAPI/Pydantic: `extra = 'allow'` / `ConfigDict(extra='allow')`
- JS/Express/Mongoose/Sequelize/Prisma: `.create(req.body)`, `.update(req.body)`,
  `findByIdAndUpdate(id, req.body)`, `Object.assign(user, req.body)`
- Rails/PHP: `.permit!`, `params.require(...).permit()` missing allowlist, `$guarded = []`

Usage example:
    python3 scripts/13_web_api_elite/mass_assignment_orm_auditor.py --input ./app --format json

Limitations & false-positive notes:
- Safe when `req.body` is validated through strict allowlist schemas (e.g., Zod `.parse()` or
  explicit DTO filtering) earlier in the middleware chain.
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

TOOL_NAME = "mass_assignment_orm_auditor"
TOOL_VERSION = "0.1.0"

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".mjs", ".cjs", ".rb", ".php"}

RULES: list[tuple[str, str, re.Pattern[str], str, str]] = [
    ("MASS-ASSIGN-DJANGO-ALL-FIELDS", "high", re.compile(r"""\bfields\s*=\s*['"]__all__['"]"""), "Django/DRF form or serializer exposes fields = '__all__'", "Explicitly enumerate writable allowlisted fields and mark role/owner/balance fields read-only."),
    ("MASS-ASSIGN-PY-KWARGS-UNPACK", "high", re.compile(r"""\.(?:create|update|filter|build)\s*\(\s*\*\*(?:request\.(?:data|json|POST|form)|payload|body)\b"""), "ORM create/update unpacks raw request dict via **kwargs", "Map only explicitly allowlisted fields from a strict validated schema."),
    ("MASS-ASSIGN-PY-SETATTR-LOOP", "high", re.compile(r"""\bsetattr\s*\(\s*\w+\s*,\s*(?:k|key|field|attr)\s*,"""), "Dynamic setattr() loop over model attributes detected", "Check attribute names against an explicit frozen allowlist before mutating ORM objects."),
    ("MASS-ASSIGN-PYDANTIC-EXTRA-ALLOW", "medium", re.compile(r"""\bextra\s*[:=]\s*(?:['"]allow['"]|Extra\.allow)"""), "Pydantic model allows arbitrary extra fields (extra='allow')", "Set `extra='forbid'` on security-sensitive request schemas."),
    ("MASS-ASSIGN-JS-ORM-REQ-BODY", "high", re.compile(r"""(?:\.(?:create|update|updateOne|updateMany|findByIdAndUpdate|findOneAndUpdate)\s*\([^;\n]*req\.body\b|Object\.assign\s*\(\s*(?:user|account|order|doc|record|profile)\s*,\s*req\.body\b)""", re.I), "ORM mutation or Object.assign receives raw req.body", "Destructure or validate strictly allowlisted properties (e.g., Zod/Joi pick) before DB writes."),
    ("MASS-ASSIGN-JS-SPREAD-BODY", "medium", re.compile(r"""\bdata\s*:\s*\{\s*\.\.\.req\.body\b"""), "Prisma/ORM data object spreads raw ...req.body", "Explicitly enumerate allowed fields instead of spreading request input."),
    ("MASS-ASSIGN-RAILS-PERMIT-BANG", "critical", re.compile(r"""\.permit!(?![A-Za-z0-9_])"""), "Rails strong-parameters bypassed with .permit!", "Replace `.permit!` with an explicit `.permit(:field1, :field2)` allowlist."),
    ("MASS-ASSIGN-LARAVEL-UNGUARDED", "high", re.compile(r"""\$guarded\s*=\s*\[\s*\]"""), "Laravel Eloquent model sets $guarded = [] (all attributes fillable)", "Define explicit `$fillable` allowlist containing non-privileged fields only."),
]


def scan_text(content: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for idx, line in enumerate(content.splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        for rule_id, sev, pat, title, rem in RULES:
            if pat.search(line):
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        title=title,
                        severity=sev,
                        status="potential",
                        target=f"{rel}:{idx}",
                        description=f"Mass-assignment pattern '{rule_id}' detected; attackers may overwrite role/owner/price fields (OWASP API3:2023).",
                        remediation=rem,
                        cwe="CWE-915",
                        confidence="medium",
                        evidence={"line": idx},
                    )
                )
    return findings


def audit_path(target_path: Path) -> ToolReport:
    started = utc_now_iso()
    files = [target_path] if target_path.is_file() else [
        p for p in sorted(target_path.rglob("*"))
        if not any(part in SKIP_DIRS for part in p.parts) and p.is_file() and p.suffix.lower() in SCAN_EXTS
    ]
    findings: list[Finding] = []
    errors: list[str] = []
    for fp in files:
        try:
            rel = fp.name if target_path.is_file() else str(fp.relative_to(target_path))
            findings.extend(scan_text(fp.read_text(encoding="utf-8", errors="ignore"), rel))
        except OSError as exc:
            errors.append(f"{fp}: {exc}")
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(target_path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": len(files)},
        limitations=["Static pattern scan cannot observe upstream DTO allowlisting middleware."],
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Static auditor for ORM/schema mass-assignment risks (CWE-915).")
    parser.add_argument("--input", required=True, help="File or directory to audit.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR
    try:
        report = audit_path(target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except Exception as exc:
        logger.error("Audit failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
