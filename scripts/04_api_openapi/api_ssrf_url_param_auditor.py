#!/usr/bin/env python3
"""Flag OpenAPI URL/callback/webhook parameters needing SSRF egress allowlists (API7:2023).

Resolves local `#/` `$ref`s safely (cycle-protected) across query/header/path parameters and
requestBody schemas to spot fields suggesting server-side URL fetching (`url`, `uri`, `webhook`,
`callback`, `endpoint`, `avatar_url`, `image_url`, `feed_url`, `proxy`, `target`, `host`) that
lack `enum` or restrictive `pattern` constraints.

Usage example:
    python3 scripts/04_api_openapi/api_ssrf_url_param_auditor.py --spec openapi.json --format json

Limitations & false-positive notes:
- Schema metadata cannot prove whether the server actually fetches the supplied URL or merely stores it.
- Purely client-side or stored profile links may be benign if never fetched server-side.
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

TOOL_NAME = "api_ssrf_url_param_auditor"
TOOL_VERSION = "0.1.0"

SSRF_NAME_RE = re.compile(
    r"(?:^|_)(?:url|uri|webhook|callback|endpoint|proxy|fetch|feed|avatar_?url|image_?url|icon_?url|logo_?url|import_?url|source_?url|target_?url|redirect_?url|dest_?url|host|domain)$|(?:Url|Uri|Webhook|Callback|Endpoint)$",
)
HIGH_RISK_NAMES = {"webhook", "callback", "proxy", "fetch", "feed", "import_url", "target_url", "source_url", "webhook_url", "callback_url"}
HTTP_METHODS = {"get", "post", "put", "patch", "delete"}


def _resolve(doc: dict[str, Any], ref: str) -> dict[str, Any] | None:
    if not ref.startswith("#/"):
        return None
    cur: Any = doc
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur if isinstance(cur, dict) else None


def load_spec(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        import yaml

        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict) or ("openapi" not in data and "swagger" not in data):
        raise ValueError("Document must be an OpenAPI/Swagger object.")
    return data


def _is_url_schema(name: str, sch: dict[str, Any]) -> bool:
    fmt = str(sch.get("format", "")).lower()
    if fmt in {"uri", "url", "iri"}:
        return True
    return bool(SSRF_NAME_RE.search(name))


def _walk_schema(doc: dict[str, Any], sch: Any, visited: set[str], prefix: str) -> list[tuple[str, dict[str, Any]]]:
    hits: list[tuple[str, dict[str, Any]]] = []
    if not isinstance(sch, dict):
        return hits
    if "$ref" in sch:
        ref = str(sch["$ref"])
        if ref in visited:
            return hits
        resolved = _resolve(doc, ref)
        return _walk_schema(doc, resolved, visited | {ref}, prefix) if resolved else hits
    for k, v in (sch.get("properties") or {}).items():
        if not isinstance(v, dict):
            continue
        full = f"{prefix}.{k}" if prefix else str(k)
        target_v = _resolve(doc, str(v["$ref"])) if "$ref" in v else v
        if isinstance(target_v, dict) and _is_url_schema(str(k), target_v):
            hits.append((full, target_v))
        hits.extend(_walk_schema(doc, v, visited, full))
    if "items" in sch:
        hits.extend(_walk_schema(doc, sch["items"], visited, f"{prefix}[]"))
    return hits


def audit_ssrf_surface(spec: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    candidates = 0

    for path_key, path_item in sorted((spec.get("paths") or {}).items()):
        if not isinstance(path_item, dict):
            continue
        shared_params = path_item.get("parameters") or []
        for method, op in sorted(path_item.items()):
            ml = method.lower()
            if ml not in HTTP_METHODS or not isinstance(op, dict):
                continue
            op_label = f"{ml.upper()} {path_key}"

            # Parameters
            for raw_p in [*shared_params, *(op.get("parameters") or [])]:
                p = _resolve(spec, str(raw_p["$ref"])) if isinstance(raw_p, dict) and "$ref" in raw_p else raw_p
                if not isinstance(p, dict):
                    continue
                pname = str(p.get("name", ""))
                sch = p.get("schema") if isinstance(p.get("schema"), dict) else p
                if not _is_url_schema(pname, sch):
                    continue
                if "enum" in sch:
                    continue
                candidates += 1
                has_pat = bool(sch.get("pattern"))
                tail = pname.lower().split(".")[-1]
                sev = "medium" if (tail in HIGH_RISK_NAMES and not has_pat) else "low"
                findings.append(
                    Finding(
                        rule_id="API-SSRF-PARAM-REVIEW",
                        title=f"URL-like parameter '{pname}' lacks strict allowlist/enum ({op_label})",
                        severity=sev,
                        status="potential",
                        target=op_label,
                        description=(
                            f"Parameter '{pname}' (in={p.get('in')}) accepts URL/host input without an enum constraint"
                            + (" or regex pattern." if not has_pat else " (verify regex blocks internal IPs/schemes).")
                        ),
                        remediation="Enforce server-side scheme allowlist (https only), resolved IP blocking (RFC1918, loopback, link-local 169.254.0.0/16), disabled redirects, and egress firewall rules.",
                        cwe="CWE-918",
                        confidence="medium" if tail in HIGH_RISK_NAMES else "low",
                        evidence={"location": "parameter", "in": p.get("in"), "name": pname, "format": sch.get("format"), "has_pattern": has_pat},
                        false_positive_notes="Benign if value is only stored/displayed and never fetched server-side.",
                    )
                )

            # Request body fields
            rb_content = ((op.get("requestBody") or {}).get("content")) or {}
            for media in rb_content.values():
                if not isinstance(media, dict) or "schema" not in media:
                    continue
                for fname, fsch in _walk_schema(spec, media["schema"], set(), ""):
                    if "enum" in fsch:
                        continue
                    candidates += 1
                    has_pat = bool(fsch.get("pattern"))
                    tail = fname.lower().rsplit(".", 1)[-1].replace("[]", "")
                    sev = "medium" if (tail in HIGH_RISK_NAMES and not has_pat) else "low"
                    findings.append(
                        Finding(
                            rule_id="API-SSRF-BODY-FIELD-REVIEW",
                            title=f"URL-like body field '{fname}' lacks strict allowlist/enum ({op_label})",
                            severity=sev,
                            status="potential",
                            target=op_label,
                            description="Request body field may accept arbitrary URLs/hosts; review server-side fetch behavior (OWASP API7:2023).",
                            remediation="Restrict schemes/hosts via allowlist, validate DNS resolution against private/loopback/link-local ranges, and avoid following redirects.",
                            cwe="CWE-918",
                            confidence="medium" if tail in HIGH_RISK_NAMES else "low",
                            evidence={"location": "requestBody", "field": fname, "format": fsch.get("format"), "has_pattern": has_pat},
                            false_positive_notes="Benign if the API never initiates outbound requests to this URL.",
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
        metadata={"ssrf_candidates": candidates},
        limitations=["Static OpenAPI metadata review only; confirm server-side outbound fetch paths in code."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit OpenAPI URL/callback/webhook parameters for SSRF egress review.")
    parser.add_argument("--spec", required=True, help="Path to OpenAPI JSON/YAML spec.")
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.spec)
    if not path.is_file():
        logger.error("Spec file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = audit_ssrf_surface(load_spec(path), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except (ValueError, ImportError, json.JSONDecodeError) as exc:
        logger.error("Invalid OpenAPI spec: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
