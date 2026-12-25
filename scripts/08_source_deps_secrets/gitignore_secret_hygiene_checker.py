#!/usr/bin/env python3
"""Verify `.gitignore` excludes sensitive files (`.env`, private keys, keystores, credential stores).

Uses `fnmatch` simulation against representative sensitive filenames while honoring negation rules (`!`).

Usage example:
    python3 scripts/08_source_deps_secrets/gitignore_secret_hygiene_checker.py --input .gitignore --format json

Limitations & false-positive notes:
- Emulates core gitignore glob matching (does not replicate nested `.gitignore` precedence or git global excludes).
"""

from __future__ import annotations

import argparse
import fnmatch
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

TOOL_NAME = "gitignore_secret_hygiene_checker"
TOOL_VERSION = "0.1.0"

SENSITIVE_PROBES: list[tuple[str, str, str]] = [
    (".env", "high", "Environment variables and secrets file"),
    (".env.local", "high", "Local environment override secrets file"),
    ("secrets/app.pem", "high", "PEM private key/certificate file"),
    ("certs/server.key", "high", "TLS private key file"),
    ("mobile/release.keystore", "high", "Android release signing keystore"),
    ("mobile/app.jks", "high", "Java/Android JKS keystore"),
    ("keys/id_rsa", "high", "SSH RSA private key"),
    (".npmrc", "medium", "npm registry authentication token file"),
    ("config/service-account.p12", "high", "PKCS#12 private key/cert bundle"),
    ("data/local.sqlite3", "low", "Local SQLite database snapshot"),
]


def _matches_gitignore(rel_path: str, rules: list[str]) -> bool:
    ignored = False
    base = rel_path.rsplit("/", 1)[-1]
    for raw in rules:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        neg = line.startswith("!")
        pat = line[1:] if neg else line
        anchored = pat.startswith("/")
        pat_clean = pat.lstrip("/").rstrip("/")
        if anchored:
            hit = fnmatch.fnmatch(rel_path, pat_clean) or fnmatch.fnmatch(rel_path, pat_clean + "/*")
        else:
            hit = (
                fnmatch.fnmatch(base, pat_clean)
                or fnmatch.fnmatch(rel_path, pat_clean)
                or fnmatch.fnmatch(rel_path, f"*/{pat_clean}")
                or (pat_clean.startswith("**/") and fnmatch.fnmatch(base, pat_clean[3:]))
            )
        if hit:
            ignored = not neg
    return ignored


def audit_gitignore(path: Path) -> ToolReport:
    started = utc_now_iso()
    rules = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    findings: list[Finding] = []
    covered = 0
    for probe, sev, label in SENSITIVE_PROBES:
        if _matches_gitignore(probe, rules):
            covered += 1
        else:
            findings.append(
                Finding(
                    rule_id="GITIGNORE-MISSING-PATTERN",
                    title=f".gitignore does not ignore '{probe}' ({label})",
                    severity=sev,
                    status="verified",
                    target=str(path),
                    description=f"Representative sensitive file '{probe}' is not matched by active .gitignore patterns.",
                    remediation=f"Add an ignore rule matching `{probe.rsplit('/', 1)[-1] if '/' not in probe else '*' + Path(probe).suffix}` (keep safe `.env.example` via `!.env.example` if desired).",
                    cwe="CWE-540",
                    confidence="high",
                    evidence={"probe": probe},
                )
            )
    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=str(path),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"probes_total": len(SENSITIVE_PROBES), "probes_covered": covered, "rule_lines": len(rules)},
        limitations=["Checks a single .gitignore file; does not inspect already-tracked files in git history."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Verify .gitignore excludes .env, keys, and credential stores.")
    parser.add_argument("--input", required=True, help="Path to .gitignore file.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("File not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = audit_gitignore(path)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except Exception as exc:
        logger.error("Audit failed: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
