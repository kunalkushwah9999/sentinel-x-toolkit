#!/usr/bin/env python3
"""Offline auditor for Python (`requirements.txt`, `pyproject.toml`) and npm (`package.json`) manifests.

Parses declared dependencies, flags pinning/supply-chain hygiene issues (unpinned
specs, git/VCS/URL sources, wildcard ranges, missing hashes), and optionally
outputs an OSV.dev batch query payload file (`--emit-osv-queries`).

Usage example:
    python3 scripts/08_source_deps_secrets/dependency_manifest_auditor.py \
        --input requirements.txt --emit-osv-queries osv_queries.json --format json

Limitations & false-positive notes:
- Offline analysis only; does not query NVD/OSV live or confirm CVEs by itself.
- Libraries (`pyproject.toml`) often intentionally declare broad compatible version
  ranges, whereas deployed applications should pin exact versions/lockfiles.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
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
    atomic_write_text,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)

TOOL_NAME = "dependency_manifest_auditor"
TOOL_VERSION = "0.1.0"

REQ_NAME_RE = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$")


def _parse_requirements_txt(text: str) -> list[dict[str, Any]]:
    deps: list[dict[str, Any]] = []
    for line_no, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-r ", "--requirement", "-c ", "--constraint", "-i ", "--index-url", "--extra-index-url", "--find-links", "-f ")):
            continue
        has_hash = "--hash=" in line
        cleaned = re.sub(r"--hash=\S+", "", line).strip().rstrip("\\").strip()
        spec_no_marker = cleaned.split(";", 1)[0].strip()
        if spec_no_marker.startswith(("git+", "http://", "https://", "hg+", "svn+", "file:")) or " @ " in spec_no_marker:
            name = spec_no_marker.split(" @ ", 1)[0].strip() if " @ " in spec_no_marker else spec_no_marker
            deps.append({"ecosystem": "PyPI", "name": name, "spec": spec_no_marker, "pinned_version": None, "source_url": True, "has_hash": has_hash, "line": line_no})
            continue
        m = REQ_NAME_RE.match(spec_no_marker)
        if not m:
            continue
        name, spec = m.group(1), m.group(2).strip()
        pinned = spec[2:].strip() if spec.startswith("==") and "," not in spec else None
        deps.append({"ecosystem": "PyPI", "name": name, "spec": spec, "pinned_version": pinned, "source_url": False, "has_hash": has_hash, "line": line_no})
    return deps


def _parse_pyproject_toml(text: str) -> list[dict[str, Any]]:
    data = tomllib.loads(text)
    deps: list[dict[str, Any]] = []
    project_deps = (data.get("project") or {}).get("dependencies") or []
    opt_deps = (data.get("project") or {}).get("optional-dependencies") or {}
    all_specs = list(project_deps)
    if isinstance(opt_deps, dict):
        for group_vals in opt_deps.values():
            if isinstance(group_vals, list):
                all_specs.extend(group_vals)
    for spec_raw in all_specs:
        parsed = _parse_requirements_txt(str(spec_raw))
        deps.extend(parsed)
    return deps


def _parse_package_json(text: str) -> list[dict[str, Any]]:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("package.json root must be an object.")
    deps: list[dict[str, Any]] = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        block = data.get(section) or {}
        if not isinstance(block, dict):
            continue
        for name, spec_raw in block.items():
            spec = str(spec_raw).strip()
            is_url = spec.startswith(("git+", "http://", "https://", "file:", "github:"))
            pinned = spec if re.match(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$", spec) else None
            deps.append({"ecosystem": "npm", "name": str(name), "spec": spec, "pinned_version": pinned, "source_url": is_url, "has_hash": False, "section": section})
    return deps


def parse_manifest(path: Path) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    name = path.name.lower()
    if name.endswith(".toml"):
        return _parse_pyproject_toml(text)
    if name.endswith(".json"):
        return _parse_package_json(text)
    return _parse_requirements_txt(text)


def audit_dependencies(deps: list[dict[str, Any]], target: str) -> tuple[ToolReport, list[dict[str, Any]]]:
    started = utc_now_iso()
    findings: list[Finding] = []
    osv_queries: list[dict[str, Any]] = []
    seen_names: set[tuple[str, str]] = set()
    is_pyproject = target.lower().endswith("pyproject.toml")

    for dep in deps:
        eco = dep["ecosystem"]
        name = dep["name"]
        spec = dep["spec"]
        key = (eco, name.lower())
        if key in seen_names:
            findings.append(
                Finding(
                    rule_id="DEP-DUPLICATE",
                    title=f"Duplicate dependency declaration: {name}",
                    severity="info",
                    status="verified",
                    target=target,
                    description=f"Package `{name}` ({eco}) appears multiple times in the manifest.",
                    remediation="Consolidate duplicate entries to avoid ambiguous version resolution.",
                    confidence="high",
                )
            )
        seen_names.add(key)

        if dep["source_url"]:
            sev = "medium" if "http://" in spec.lower() else "low"
            findings.append(
                Finding(
                    rule_id="DEP-DIRECT-URL-SOURCE",
                    title=f"Dependency '{name}' installed from direct URL/VCS reference",
                    severity=sev,
                    status="verified",
                    target=target,
                    description=f"Spec `{spec}` bypasses standard registry release metadata/immutability guarantees.",
                    remediation="Prefer versioned registry packages pinned with integrity hashes, or commit SHA pins over HTTPS.",
                    cwe="CWE-829",
                    confidence="high",
                )
            )
        elif not spec or spec in {"*", "latest"}:
            findings.append(
                Finding(
                    rule_id="DEP-UNCONSTRAINED",
                    title=f"Dependency '{name}' has no version constraint",
                    severity="medium",
                    status="verified",
                    target=target,
                    description=f"Unconstrained dependency (`{name}{spec}`) pulls arbitrary future versions.",
                    remediation="Pin exact versions in application lockfiles/manifests and review upgrades.",
                    cwe="CWE-1104",
                    confidence="high",
                )
            )
        elif not dep["pinned_version"] and not is_pyproject:
            findings.append(
                Finding(
                    rule_id="DEP-UNPINNED-RANGE",
                    title=f"Dependency '{name}' uses floating version range ({spec})",
                    severity="low",
                    status="potential",
                    target=target,
                    description="Floating ranges can introduce unexpected breaking or vulnerable versions across builds.",
                    remediation="Generate and enforce a lockfile (or exact pins with hashes) for deployments.",
                    cwe="CWE-1104",
                    confidence="medium",
                    false_positive_notes="Acceptable when a separate lockfile (`package-lock.json`, `poetry.lock`, `uv.lock`) enforces exact versions.",
                )
            )

        if eco == "PyPI" and dep["pinned_version"] and not dep["has_hash"] and not is_pyproject:
            findings.append(
                Finding(
                    rule_id="DEP-MISSING-HASH",
                    title=f"Pinned PyPI dependency '{name}=={dep['pinned_version']}' lacks --hash",
                    severity="info",
                    status="potential",
                    target=target,
                    description="Hash-checking mode protects deployments against tampered registry artifacts.",
                    remediation="Use `pip-compile --generate-hashes` or `uv`/`poetry` lockfiles.",
                    cwe="CWE-353",
                    confidence="medium",
                    false_positive_notes="Optional for small internal labs or when verified by an external lockfile.",
                )
            )

        if dep["pinned_version"]:
            osv_queries.append(
                {
                    "package": {"name": name, "ecosystem": eco},
                    "version": dep["pinned_version"],
                }
            )

    report = ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={
            "dependency_count": len(deps),
            "pinned_count": sum(1 for d in deps if d["pinned_version"]),
            "osv_query_count": len(osv_queries),
            "dependencies": deps,
        },
        limitations=[
            "Offline parser; does not contact OSV.dev or NVD for live CVE status.",
            "Transitive dependencies require lockfiles (not expanded here).",
        ],
    )
    return report, osv_queries


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit dependency manifests offline and emit OSV batch queries.")
    parser.add_argument("--input", required=True, help="Path to requirements.txt, pyproject.toml, or package.json.")
    parser.add_argument("--emit-osv-queries", help="Optional path to write OSV /v1/querybatch JSON payload.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Manifest not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        deps = parse_manifest(path)
        report, osv_queries = audit_dependencies(deps, str(path))
        if args.emit_osv_queries:
            atomic_write_text(args.emit_osv_queries, json.dumps({"queries": osv_queries}, indent=2) + "\n")
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except (ValueError, json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
        logger.error("Invalid manifest: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
