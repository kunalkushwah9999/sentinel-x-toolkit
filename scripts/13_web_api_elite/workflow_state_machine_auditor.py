#!/usr/bin/env python3
"""Audit workflow state-machine definitions (JSON/YAML) for skip-ahead and logic flaws (CWE-841).

Example format:
    {
      "initial": "draft",
      "terminal": ["completed", "refunded", "cancelled"],
      "critical_states": ["paid", "approved", "verified"],
      "transitions": [
        {"from": "draft", "to": "pending_payment", "roles": ["customer"]},
        {"from": "pending_payment", "to": "paid", "roles": ["payment_webhook"]},
        {"from": "paid", "to": "completed", "roles": ["fulfillment"]}
      ]
    }

Checks:
- Direct bypass edges from `initial` to `completed`/`shipped`/`fulfilled` skipping `critical_states`
- Outgoing edges leaving `terminal` states (resurrecting refunded/cancelled/completed orders!)
- Transitions lacking explicit `roles` / authorization guard
- Unreachable states (dead logic) or missing initial/terminal definitions

Usage example:
    python3 scripts/13_web_api_elite/workflow_state_machine_auditor.py --input order_fsm.json --format json

Limitations & false-positive notes:
- Validates declared FSM models; runtime handlers must still enforce atomic compare-and-swap transitions.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict, deque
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

TOOL_NAME = "workflow_state_machine_auditor"
TOOL_VERSION = "0.1.0"


def _load(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        import yaml

        data = yaml.safe_load(text)
    else:
        data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("FSM config root must be an object.")
    return data


def audit_fsm(doc: dict[str, Any], target: str) -> ToolReport:
    started = utc_now_iso()
    findings: list[Finding] = []
    initial = str(doc.get("initial") or "").strip()
    terminal = {str(s) for s in (doc.get("terminal") or [])}
    critical = {str(s) for s in (doc.get("critical_states") or [])}
    transitions = doc.get("transitions") or []
    if not initial or not isinstance(transitions, list):
        raise ValueError("FSM requires 'initial' string and 'transitions' array.")

    adj: dict[str, list[dict[str, Any]]] = defaultdict(list)
    all_states: set[str] = {initial, *terminal, *critical}
    for idx, t in enumerate(transitions, 1):
        if not isinstance(t, dict) or not t.get("from") or not t.get("to"):
            continue
        src, dst = str(t["from"]), str(t["to"])
        all_states.update((src, dst))
        adj[src].append(t)

        if src in terminal and dst != src:
            findings.append(Finding("FSM-TERMINAL-RESURRECTION", f"Transition leaves terminal state '{src}' -> '{dst}'", "high", "verified", f"{src}->{dst}", "Re-opening completed/refunded/cancelled records enables double-refund or state-abuse bugs (WSTG-BUSL-06).", "Keep terminal states immutable or route reversals through an explicit audited new record.", "CWE-841", "high"))
        if not (t.get("roles") or t.get("guard") or t.get("auth")):
            findings.append(Finding("FSM-TRANSITION-NO-AUTHZ", f"Transition '{src}' -> '{dst}' omits roles/guard constraint", "medium", "potential", f"{src}->{dst}", "Workflow transitions without explicit actor/role checks risk unauthorized state advancement.", "Define allowed roles/actors and verify inside atomic DB transition checks.", "CWE-862", "medium"))

    # BFS reachability & check if any terminal state is reachable from initial WITHOUT passing through any critical_state
    reachable: set[str] = {initial}
    q: deque[tuple[str, bool]] = deque([(initial, initial in critical)])
    bypass_found: set[str] = set()
    visited_states: set[tuple[str, bool]] = {(initial, initial in critical)}

    while q:
        cur, passed_crit = q.popleft()
        if cur in terminal and critical and not passed_crit and cur not in {"cancelled", "canceled", "rejected", "expired", "failed"}:
            bypass_found.add(cur)
        for edge in adj.get(cur, []):
            nxt = str(edge["to"])
            reachable.add(nxt)
            nxt_crit = passed_crit or (nxt in critical)
            state_key = (nxt, nxt_crit)
            if state_key not in visited_states:
                visited_states.add(state_key)
                q.append(state_key)

    for term in sorted(bypass_found):
        findings.append(Finding("FSM-CRITICAL-STEP-BYPASS", f"Terminal state '{term}' reachable from '{initial}' bypassing critical state(s) {sorted(critical)}", "critical", "verified", f"{initial}..>{term}", "Workflow allows completing a flow without passing mandatory payment/approval/verification gates (WSTG-BUSL-06 / CWE-841).", "Remove bypass edges and enforce prerequisite state invariants atomically.", "CWE-841", "high", evidence={"initial": initial, "terminal": term, "critical_states": sorted(critical)}))

    for st in sorted(all_states - reachable):
        findings.append(Finding("FSM-UNREACHABLE-STATE", f"State '{st}' is unreachable from initial '{initial}'", "info", "informational", st, "Unreachable states indicate stale policy definitions or missing transitions.", "Clean up dead states or verify transition graph.", "CWE-1059", "high"))

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="offline-static",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"states_total": len(all_states), "transitions": len(transitions), "bypassed_terminals": sorted(bypass_found)},
        limitations=["Analyzes declared FSM transitions; verify runtime DB locks prevent concurrent race transitions."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit workflow state-machine JSON/YAML for bypasses (CWE-841).")
    parser.add_argument("--input", required=True, help="FSM JSON or YAML file.")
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
        report = audit_fsm(_load(path), str(path))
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
