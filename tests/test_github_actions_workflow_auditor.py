"""Tests for scripts/07_cloud_infra/github_actions_workflow_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("github_actions_workflow_auditor", ROOT / "scripts/07_cloud_infra/github_actions_workflow_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_gha_workflow_flags_risks(tmp_path: Path) -> None:
    pytest.importorskip("yaml")
    wf = tmp_path / "ci.yml"
    wf.write_text(
        """
name: test
on: [pull_request_target]
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: someorg/someaction@v1
      - run: echo "${{ github.event.pull_request.title }}"
""",
        encoding="utf-8",
    )
    out = tmp_path / "gha.json"
    rc = MOD.main(["--input", str(wf), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "GHA-PERMISSIONS-WRITE-ALL" in rules
    assert "GHA-PULL-REQUEST-TARGET" in rules
    assert "GHA-UNPINNED-ACTION" in rules
    assert "GHA-EXPRESSION-INJECTION-RISK" in rules
