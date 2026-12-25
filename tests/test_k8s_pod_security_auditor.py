"""Tests for scripts/07_cloud_infra/k8s_pod_security_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("k8s_pod_security_auditor", ROOT / "scripts/07_cloud_infra/k8s_pod_security_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_k8s_pod_flags_baseline_and_restricted_violations(tmp_path: Path) -> None:
    pytest.importorskip("yaml")
    manifest = tmp_path / "deploy.yaml"
    manifest.write_text(
        """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: risky-api
  namespace: prod
spec:
  template:
    spec:
      hostNetwork: true
      hostPID: true
      volumes:
        - name: host-root
          hostPath:
            path: /
      containers:
        - name: app
          image: myapp:latest
          ports:
            - containerPort: 8080
              hostPort: 8080
          securityContext:
            privileged: true
            runAsUser: 0
            capabilities:
              add: ["SYS_ADMIN"]
---
apiVersion: v1
kind: Pod
metadata:
  name: clean-pod
  namespace: prod
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: web
      image: myrepo/web@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
      resources:
        limits:
          memory: 128Mi
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
""",
        encoding="utf-8",
    )
    out = tmp_path / "k8s.json"
    rc = MOD.main(["--input", str(manifest), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["metadata"]["workloads_audited"] == 2
    risky_rules = {f["rule_id"] for f in data["findings"] if "risky-api" in f["target"]}
    clean_findings = [f for f in data["findings"] if "clean-pod" in f["target"]]
    assert clean_findings == []
    for expected in (
        "K8S-HOSTNETWORK",
        "K8S-HOSTPID",
        "K8S-HOSTPATH-VOLUME",
        "K8S-PRIVILEGED-CONTAINER",
        "K8S-RUN-AS-ROOT",
        "K8S-DANGEROUS-CAPS",
        "K8S-HOST-PORT",
        "K8S-IMAGE-LATEST",
        "K8S-MISSING-SECCOMP",
        "K8S-NO-RESOURCE-LIMITS",
    ):
        assert expected in risky_rules
