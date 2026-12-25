#!/usr/bin/env python3
"""Safely lint YAML files using `yaml.SafeLoader`, catching duplicate keys and anchor bombs.

Checks:
- Dangerous YAML tags (`!!python/object`, `!!python/module`, etc.) rejected strictly!
- Duplicate mapping keys (which silently overwrite earlier values in standard `yaml.safe_load` —
  a classic config-bypass / policy-shadowing bug!)
- Excessive YAML anchor/alias counts (billion-laughs / alias-expansion DoS hygiene)
- Multi-document syntax errors

Usage example:
    python3 scripts/11_utilities/yaml_lint_safe.py --input config.yaml --format json --fail-on-findings

Limitations & false-positive notes:
- Requires `PyYAML`; refuses unsafe loaders unconditionally.
"""

from __future__ import annotations

import argparse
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

TOOL_NAME = "yaml_lint_safe"
TOOL_VERSION = "0.1.0"
UNSAFE_TAG_RE = re.compile(r"!!(?:python|ruby|java|perl|php)/", re.I)
ANCHOR_RE = re.compile(r"(?:^|[\s\[{,])&([A-Za-z0-9_-]+)")
ALIAS_RE = re.compile(r"(?:^|[\s\[{,:])\*([A-Za-z0-9_-]+)")


def lint_yaml_text(text: str, target: str, max_aliases: int = 20) -> ToolReport:
    import yaml

    started = utc_now_iso()
    findings: list[Finding] = []
    dupes: list[tuple[str, int]] = []

    if UNSAFE_TAG_RE.search(text):
        findings.append(Finding("YAML-UNSAFE-TAG", "Unsafe language-object YAML tag detected", "critical", "verified", target, "Arbitrary object-deserialization YAML tags allow code execution under unsafe loaders.", "Remove unsafe tags and enforce `yaml.safe_load` everywhere.", "CWE-502", "high"))

    anchors = ANCHOR_RE.findall(text)
    aliases = ALIAS_RE.findall(text)
    if len(aliases) > max_aliases:
        findings.append(Finding("YAML-EXCESSIVE-ALIASES", f"YAML contains {len(aliases)} alias references (limit={max_aliases})", "medium", "verified", target, "Excessive alias reuse risks YAML anchor-expansion ('billion laughs') memory exhaustion.", "Inline small configs or cap alias depth/size in parser.", "CWE-776", "high", evidence={"anchors": len(anchors), "aliases": len(aliases)}))

    class StrictSafeLoader(yaml.SafeLoader):
        pass

    def construct_mapping(loader: Any, node: Any, deep: bool = False) -> dict[Any, Any]:
        mapping: dict[Any, Any] = {}
        for key_node, val_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            try:
                if key in mapping:
                    dupes.append((str(key), key_node.start_mark.line + 1))
            except TypeError:
                pass
            mapping[key] = loader.construct_object(val_node, deep=deep)
        return mapping

    StrictSafeLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, construct_mapping)

    doc_count = 0
    try:
        for _ in yaml.load_all(text, Loader=StrictSafeLoader):
            doc_count += 1
    except yaml.YAMLError as exc:
        findings.append(Finding("YAML-PARSE-ERROR", f"Safe YAML parse failed: {str(exc).splitlines()[0][:120]}", "high", "verified", target, "Document contains syntax error or forbidden unsafe tag.", "Fix YAML syntax and remove non-standard tags.", "CWE-20", "high"))

    for k, ln in dupes:
        findings.append(Finding("YAML-DUPLICATE-KEY", f"Duplicate mapping key '{k}' on line {ln}", "high", "verified", f"{target}:{ln}", "Duplicate keys silently shadow earlier security settings across parsers with differing precedence.", "Deduplicate mapping keys explicitly.", "CWE-20", "high", evidence={"key": k, "line": ln}))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"documents": doc_count, "duplicate_keys": len(dupes), "anchors": len(anchors), "aliases": len(aliases)},
        limitations=["Strictly uses yaml.SafeLoader subclass; custom vendor YAML tags are rejected."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Safely lint YAML files for duplicate keys, unsafe tags, and alias bombs.")
    parser.add_argument("--input", required=True, help="YAML file to lint.")
    parser.add_argument("--max-aliases", type=int, default=20)
    add_common_args(parser)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)
    path = Path(args.input)
    if not path.is_file():
        logger.error("YAML file not found: %s", path)
        return EXIT_INPUT_ERROR
    try:
        report = lint_yaml_text(path.read_text(encoding="utf-8"), str(path), max_aliases=args.max_aliases)
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, args.fail_on_findings)
    except ImportError as exc:
        logger.error("PyYAML required: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
