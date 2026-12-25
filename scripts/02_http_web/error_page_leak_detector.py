#!/usr/bin/env python3
"""Scan captured HTTP error bodies for stack traces, DB errors, and internal path leaks.

Detects:
- Python tracebacks (`Traceback (most recent call last):`)
- Java/Kotlin stack traces (`at com.foo.Bar(File.java:123)`)
- Node.js / V8 stack traces (`TypeError: ... \n    at ...`)
- .NET / ASP.NET Yellow-Screen exceptions (`System.NullReferenceException`)
- PHP warnings/fatal errors (`Fatal error: ... in /var/www/...`)
- Django/Flask/Werkzeug/Spring debug error indicators
- SQL/database error leaks (Postgres, MySQL, Oracle, MSSQL, SQLite)
- Absolute internal filesystem path disclosures (`/var/www/`, `/home/`, `C:\\Users\\`)

Usage example:
    python3 scripts/02_http_web/error_page_leak_detector.py --input error_body.html --format json

Limitations & false-positive notes:
- Captures may intentionally contain documentation snippets describing error messages.
- Secret-bearing lines are redacted/truncated before inclusion in output.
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

TOOL_NAME = "error_page_leak_detector"
TOOL_VERSION = "0.1.0"

SIGNATURES: tuple[tuple[str, str, str, str, re.Pattern[str]], ...] = (
    ("ERR-PY-TRACEBACK", "Python traceback exposed in HTTP response", "medium", "CWE-209", re.compile(r"Traceback \(most recent call last\):")),
    ("ERR-JAVA-STACKTRACE", "Java stack trace exposed in HTTP response", "medium", "CWE-209", re.compile(r"\bat\s+[A-Za-z0-9_.$]+\([A-Za-z0-9_]+\.java:\d+\)")),
    ("ERR-DOTNET-EXCEPTION", ".NET exception stack trace exposed", "medium", "CWE-209", re.compile(r"\bSystem\.[A-Z][A-Za-z]+Exception\b.*(?:\n.*Stack Trace|at\s+[A-Z])", re.DOTALL)),
    ("ERR-PHP-ERROR", "PHP runtime error/warning disclosing path", "medium", "CWE-209", re.compile(r"\b(?:Fatal error|Warning|Parse error|Notice):.*?\bin\s+/[A-Za-z0-9_./-]+\.php\s+on\s+line\s+\d+")),
    ("ERR-NODE-STACKTRACE", "Node.js/JS stack trace exposed", "medium", "CWE-209", re.compile(r"\b(?:TypeError|ReferenceError|SyntaxError|Error):[^\n]+\n\s+at\s+[^\n]+\([^)]+:\d+:\d+\)")),
    ("ERR-DJANGO-DEBUG", "Django DEBUG error page exposed", "high", "CWE-489", re.compile(r"You['’]re seeing this error because you have\s*<code>DEBUG\s*=\s*True</code>", re.IGNORECASE)),
    ("ERR-WERKZEUG-DEBUG", "Flask/Werkzeug interactive debugger signature", "critical", "CWE-489", re.compile(r"Werkzeug Debugger|__debugger__\.js")),
    ("ERR-SQL-DETAIL", "Database/SQL error message exposed", "medium", "CWE-209", re.compile(r"(?:SQL syntax.*?MySQL|psycopg2\.(?:errors|ProgrammingError)|ORA-\d{5}|Microsoft OLE DB Provider for SQL Server|SQLite3::SQLException|sqlite3\.OperationalError)", re.IGNORECASE)),
    ("ERR-INTERNAL-PATH", "Absolute server filesystem path exposed", "low", "CWE-200", re.compile(r"(?:/var/www/[A-Za-z0-9_./-]+|/srv/[A-Za-z0-9_./-]+|/opt/[A-Za-z0-9_./-]+|C:\\\\(?:inetpub|Users|Windows)\\\\[A-Za-z0-9_.\\\\-]+)")),
)


def scan_error_body(text: str, target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []

    for rule_id, title, sev, cwe, pattern in SIGNATURES:
        match = pattern.search(text)
        if not match:
            continue
        snippet = re.sub(r"(?i)(password|secret|token|key)\s*[:=]\s*\S+", r"\1=[REDACTED]", match.group(0))
        snippet = " ".join(snippet.split())[:140]
        findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity=sev,
                status="potential",
                target=target,
                description=f"Matched verbose error indicator (excerpt: `{snippet}`).",
                remediation="Disable debug pages in production, return generic correlation-ID error responses, and log details server-side only.",
                cwe=cwe,
                confidence="high" if sev in {"critical", "high"} else "medium",
                false_positive_notes="Documentation/tutorial pages quoting error strings may trigger this signature.",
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
        metadata={"bytes_scanned": len(text.encode("utf-8"))},
        limitations=[
            "Offline body inspection only; does not trigger errors on live targets.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Detect verbose error/stack-trace leaks in captured HTTP bodies.")
    parser.add_argument("--input", required=True, help="Captured HTTP response body file.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Input file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        report = scan_error_body(path.read_text(encoding="utf-8", errors="ignore"), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
