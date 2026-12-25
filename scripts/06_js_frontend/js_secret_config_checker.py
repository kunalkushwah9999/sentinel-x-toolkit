#!/usr/bin/env python3
"""Detect client-exposed env vars (`VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, etc.) with secret names.

Values are STRICTLY REDACTED — never printed to stdout, stderr, or JSON reports.

Usage example:
    python3 scripts/06_js_frontend/js_secret_config_checker.py --input ./frontend --format json

Limitations & false-positive notes:
- Public client keys (analytics IDs, Stripe publishable `pk_` keys) are expected
  in frontend env vars; review flagged keys to verify whether they are truly public.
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

TOOL_NAME = "js_secret_config_checker"
TOOL_VERSION = "0.1.0"
SKIP_DIRS = {".git", "node_modules", ".next", "dist", "build"}
SCAN_EXTS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".env", ".local", ".production", ".development"}
PUBLIC_ENV_RE = re.compile(
    r"\b((?:VITE|REACT_APP|NEXT_PUBLIC|NUXT_PUBLIC|EXPO_PUBLIC|PUBLIC)_[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|PASSWORD|PASSWD|TOKEN|SERVICE_ROLE|DB_URL|DATABASE_URL|API_SECRET|ACCESS_KEY))\b"
)


def scan_frontend_env(target: Path) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    files = [target] if target.is_file() else [
        p for p in sorted(target.rglob("*"))
        if p.is_file()
        and not (SKIP_DIRS & set(p.parts))
        and (p.suffix.lower() in SCAN_EXTS or p.name.startswith(".env"))
    ]

    for fp in files:
        for ln, line in enumerate(fp.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if "sentinelx: ignore-public-env" in line or line.strip().startswith(("#", "//")):
                continue
            for m in PUBLIC_ENV_RE.finditer(line):
                var_name = m.group(1)
                key = (str(fp), var_name)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        rule_id="JS-PUBLIC-ENV-SECRET-NAME",
                        title=f"Client-bundled env var '{var_name}' has a secret-like name",
                        severity="high",
                        status="potential",
                        target=f"{fp}:{ln}",
                        description="Variables with public bundler prefixes are inlined verbatim into client JavaScript bundles (value strictly redacted).",
                        remediation="Remove the public prefix, rotate the credential if private, and proxy sensitive calls through a server endpoint.",
                        cwe="CWE-798",
                        confidence="medium",
                        false_positive_notes="Publishable/public keys (e.g., anonymous client IDs) may legitimately carry public prefixes.",
                    )
                )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=str(target),
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"files_scanned": len(files), "secrets_redacted": True},
        limitations=["Checks variable names only; does not verify whether the backing value is a publishable or secret key."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check frontend env vars for secret-like public-prefix names.")
    parser.add_argument("--input", required=True, help="Frontend file or directory.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    target = Path(args.input)
    if not target.exists():
        logger.error("Input path not found: %s", target)
        return EXIT_INPUT_ERROR
    try:
        report = scan_frontend_env(target)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
