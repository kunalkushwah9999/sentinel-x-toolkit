"""Shared CLI argument parsing, structured logging, reporting, and exit codes."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_INPUT_ERROR = 2
EXIT_SCOPE_VIOLATION = 3
EXIT_RUNTIME_ERROR = 4

VALID_SEVERITIES = ("info", "low", "medium", "high", "critical")
VALID_STATUSES = ("potential", "verified", "informational", "error")


class JsonLogFormatter(logging.Formatter):
    """Compact structured JSON log formatter."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(name: str, level: str = "WARNING", json_logs: bool = False) -> logging.Logger:
    logger = logging.getLogger(name)
    logger.setLevel(getattr(logging, level.upper(), logging.WARNING))
    logger.handlers.clear()
    handler = logging.StreamHandler(sys.stderr)
    if json_logs:
        handler.setFormatter(JsonLogFormatter())
    else:
        handler.setFormatter(logging.Formatter("[%(levelname)s] %(name)s: %(message)s"))
    logger.addHandler(handler)
    logger.propagate = False
    return logger


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    status: str
    target: str
    description: str
    remediation: str
    cwe: str | None = None
    confidence: str = "medium"
    evidence: dict[str, Any] = field(default_factory=dict)
    false_positive_notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ToolReport:
    tool: str
    version: str
    mode: str
    target: str
    started_at: str
    finished_at: str
    findings: list[Finding] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, int]:
        counts = {sev: 0 for sev in VALID_SEVERITIES}
        for item in self.findings:
            key = item.severity.lower()
            counts[key] = counts.get(key, 0) + 1
        counts["total"] = len(self.findings)
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "version": self.version,
            "mode": self.mode,
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
            "metadata": self.metadata,
            "limitations": self.limitations,
            "errors": self.errors,
        }


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def add_common_args(parser: argparse.ArgumentParser, *, network: bool = False) -> None:
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--output",
        help="Optional file path to write the rendered report.",
    )
    parser.add_argument(
        "--log-level",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        default="WARNING",
        help="Logging verbosity sent to stderr (default: WARNING).",
    )
    parser.add_argument(
        "--log-json",
        action="store_true",
        help="Emit structured JSON log records to stderr.",
    )
    parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with code 1 when one or more non-info findings are reported.",
    )
    if network:
        parser.add_argument(
            "--scope",
            help="Path to central scope JSON policy (required for active network checks).",
        )
        parser.add_argument(
            "--confirm-authorized",
            action="store_true",
            help="Explicitly confirm written authorization exists for active checks on in-scope targets.",
        )
        parser.add_argument(
            "--timeout",
            type=float,
            default=10.0,
            help="Network timeout in seconds (default: 10.0).",
        )


def format_report_text(report: ToolReport) -> str:
    lines = [
        f"SENTINEL-X | {report.tool} v{report.version}",
        f"Mode: {report.mode} | Target: {report.target}",
        f"Summary: {report.summary()}",
    ]
    if report.errors:
        lines.append("Errors:")
        for err in report.errors:
            lines.append(f"  - {err}")
    if not report.findings:
        lines.append("Findings: none")
    else:
        lines.append("Findings:")
        for idx, item in enumerate(report.findings, 1):
            cwe_part = f" [{item.cwe}]" if item.cwe else ""
            lines.append(
                f"  {idx}. [{item.severity.upper()}][{item.status}] {item.rule_id}{cwe_part}: {item.title}"
            )
            lines.append(f"     Target: {item.target}")
            lines.append(f"     Detail: {item.description}")
            lines.append(f"     Remediation: {item.remediation}")
            if item.false_positive_notes:
                lines.append(f"     FP Note: {item.false_positive_notes}")
    if report.limitations:
        lines.append("Limitations:")
        for lim in report.limitations:
            lines.append(f"  - {lim}")
    return "\n".join(lines) + "\n"


def atomic_write_text(path: str | Path, content: str) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".sentinelx_tmp_")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(tmp_name, target)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def emit_report(report: ToolReport, fmt: str = "text", output_path: str | None = None) -> str:
    rendered = (
        json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"
        if fmt == "json"
        else format_report_text(report)
    )
    if output_path:
        atomic_write_text(output_path, rendered)
    else:
        sys.stdout.write(rendered)
    return rendered


def exit_code_for_report(report: ToolReport, fail_on_findings: bool = False) -> int:
    if report.errors:
        return EXIT_RUNTIME_ERROR
    if fail_on_findings and any(f.severity.lower() != "info" for f in report.findings):
        return EXIT_FINDINGS
    return EXIT_OK
