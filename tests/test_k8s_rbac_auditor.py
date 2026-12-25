"""Tests for scripts/07_cloud_infra/k8s_rbac_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("k8s_rbac_auditor", ROOT / "scripts/07_cloud_infra/k8s_rbac_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_k8s_rbac_detects_wildcards_escalation_and_bindings(tmp_path: Path) -> None:
    pytest.importorskip("yaml")
    rbac = tmp_path / "rbac.yaml"
    rbac.write_text(
        """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: overbroad
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
  - apiGroups: [""]
    resources: ["secrets", "pods/exec"]
    verbs: ["get", "list", "impersonate"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: bad-bind
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
  - kind: Group
    name: system:authenticated
  - kind: ServiceAccount
    name: default
    namespace: prod
""",
        encoding="utf-8",
    )
    out = tmp_path / "rbac.json"
    rc = MOD.main(["--input", str(rbac), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "K8S-RBAC-WILDCARD-ALL" in rules
    assert "K8S-RBAC-ESCALATION-VERB" in rules
    assert "K8S-RBAC-SENSITIVE-RESOURCE" in rules
    assert "K8S-RBAC-BROAD-GROUP-BINDING" in rules
    assert "K8S-RBAC-DEFAULT-SA-ADMIN" in rules
