#!/usr/bin/env python3
"""Check RFC 8594 `Sunset` and `Deprecation` header coverage across OpenAPI specs or HAR exports.

Flags:
- Deprecated OpenAPI operations (`deprecated: true`) missing `Sunset` or `Deprecation` response headers
- Past-due `Sunset` HTTP dates in HAR/header captures (retired endpoints still serving 2xx!)
- `Deprecation: true` responses missing `Sunset` or `Link: <...>; rel="deprecation"` docs

Usage example:
    python3 scripts/04_api_openapi/api_deprecation_sunset_checker.py --input openapi.json --format json

Limitations & false-positive notes:
- Offline check against OpenAPI specs or HAR archives; un-deprecated shadow endpoints require
  separate version-sprawl and inventory reviews.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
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

TOOL_NAME = "api_deprecation_sunset_checker"
TOOL_VERSION = "0.1.0"
HTTP_METHODS = {"get", "post", "put", "patch", "delete"}


def _parse_sunset(raw: str) -> datetime | None:
    try:
        dt = parsedate_to_datetime(raw.strip())
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def audit_openapi(spec: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    deprecated = 0
    covered = 0

    for path_key, path_item in sorted((spec.get("paths") or {}).items()):
        if not isinstance(path_item, dict):
            continue
        for method, op in sorted(path_item.items()):
            ml = method.lower()
            if ml not in HTTP_METHODS or not isinstance(op, dict) or op.get("deprecated") is not True:
                continue
            deprecated += 1
            op_label = f"{ml.upper()} {path_key}"
            hdrs: set[str] = set()
            for resp in (op.get("responses") or {}).values():
                if isinstance(resp, dict):
                    hdrs.update(str(k).lower() for k in (resp.get("headers") or {}))
            has_sun = "sunset" in hdrs
            has_dep = "deprecation" in hdrs
            if has_sun and has_dep:
                covered += 1
            elif not has_sun and not has_dep:
                findings.append(Finding("DEP-NO-HEADERS", f"Deprecated operation omits both Deprecation and Sunset headers: {op_label}", "low", "verified", op_label, "Clients receive no machine-readable retirement warning (RFC 8594 / API9:2023).", "Declare `Deprecation` and `Sunset` response headers with a retirement date.", "CWE-1059", "high"))
            elif not has_sun:
                findings.append(Finding("DEP-MISSING-SUNSET", f"Deprecated operation omits Sunset header: {op_label}", "info", "verified", op_label, "Deprecation without a Sunset date leaves legacy endpoints running indefinitely.", "Add an RFC 8594 `Sunset` HTTP-date header.", "CWE-1059", "high"))
            else:
                findings.append(Finding("DEP-MISSING-DEPRECATION", f"Deprecated operation declares Sunset without Deprecation header: {op_label}", "info", "verified", op_label, "Pair Sunset with Deprecation for consistent lifecycle signaling.", "Add `Deprecation` header alongside `Sunset`.", "CWE-1059", "high"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"input_type": "openapi", "deprecated_ops": deprecated, "fully_annotated_ops": covered},
        limitations=["Checks OpenAPI metadata only; verify headers are actually emitted at runtime."],
    )


def audit_har(har: dict[str, Any], target: str, now: datetime | None = None) -> ToolReport:
    started = utc_now_iso()
    ref_now = now or datetime.now(timezone.utc)
    findings: list[Finding] = []
    entries = (har.get("log") or {}).get("entries") or []
    flagged_past = 0

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        url = str((entry.get("request") or {}).get("url", "unknown")).split("?", 1)[0]
        resp = entry.get("response") or {}
        status = int(resp.get("status", 0))
        hdrs = {str(h.get("name", "")).lower(): str(h.get("value", "")) for h in (resp.get("headers") or []) if isinstance(h, dict)}
        sunset = hdrs.get("sunset", "")
        dep = hdrs.get("deprecation", "")
        if dep and not sunset:
            findings.append(Finding("DEP-RUNTIME-NO-SUNSET", f"Response emits Deprecation without Sunset on {url}", "info", "verified", url, "Clients lack a firm retirement date.", "Add RFC 8594 `Sunset` header.", "CWE-1059", "high"))
        if sunset:
            dt = _parse_sunset(sunset)
            if dt is None:
                findings.append(Finding("DEP-INVALID-SUNSET-DATE", f"Malformed Sunset header date on {url}", "low", "verified", url, "RFC 8594 requires HTTP-date (IMF-fixdate) format.", "Format Sunset per RFC 9110 IMF-fixdate.", "CWE-20", "high", evidence={"sunset": sunset[:80]}))
            elif dt < ref_now and 200 <= status < 300:
                flagged_past += 1
                findings.append(Finding("DEP-PAST-SUNSET-STILL-LIVE", f"Endpoint still serves HTTP {status} past Sunset date on {url}", "medium", "verified", url, f"Sunset date {dt.date().isoformat()} has passed, yet endpoint remains active (API9:2023).", "Decommission the retired route or extend Sunset with risk sign-off.", "CWE-1059", "high", evidence={"sunset_utc": dt.isoformat(), "status": status}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"input_type": "har", "entries_scanned": len(entries), "past_sunset_live": flagged_past},
        limitations=["Compares Sunset dates against current system UTC clock."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check RFC 8594 Deprecation/Sunset coverage in OpenAPI or HAR.")
    parser.add_argument("--input", required=True, help="OpenAPI JSON/YAML or HAR file.")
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
        text = path.read_text(encoding="utf-8")
        if path.suffix.lower() in {".yaml", ".yml"}:
            import yaml

            data = yaml.safe_load(text)
        else:
            data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("Input root must be a JSON/YAML object.")
        if "openapi" in data or "swagger" in data:
            report = audit_openapi(data, str(path))
        elif "log" in data and isinstance((data.get("log") or {}).get("entries"), list):
            report = audit_har(data, str(path))
        else:
            raise ValueError("Input must be an OpenAPI/Swagger spec or HAR archive.")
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
