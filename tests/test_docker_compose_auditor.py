"""Tests for scripts/07_cloud_infra/docker_compose_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("docker_compose_auditor", ROOT / "scripts/07_cloud_infra/docker_compose_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_compose_flags_risks_and_redacts_env(tmp_path: Path) -> None:
    pytest.importorskip("yaml")
    secret_val = "ComposeHardcodedPassword99"
    comp = tmp_path / "docker-compose.yml"
    comp.write_text(
        f"""
services:
  api:
    image: myapi:latest
    privileged: true
    network_mode: host
    user: root
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    cap_add:
      - SYS_ADMIN
    security_opt:
      - seccomp:unconfined
    ports:
      - "5432:5432"
    environment:
      DB_PASSWORD: "{secret_val}"
      API_TOKEN: "${{API_TOKEN}}"
""",
        encoding="utf-8",
    )
    out = tmp_path / "comp.json"
    rc = MOD.main(["--input", str(comp), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    raw = out.read_text(encoding="utf-8")
    assert secret_val not in raw
    findings = json.loads(raw)["findings"]
    rules = {f["rule_id"] for f in findings}
    assert "COMPOSE-PRIVILEGED" in rules
    assert "COMPOSE-NETWORK_MODE-HOST" in rules
    assert "COMPOSE-ROOT-USER" in rules
    assert "COMPOSE-DOCKER-SOCKET" in rules
    assert "COMPOSE-DANGEROUS-CAPS" in rules
    assert "COMPOSE-UNCONFINED-SECURITY-OPT" in rules
    assert "COMPOSE-NO-NEW-PRIVS-MISSING" in rules
    assert "COMPOSE-UNPINNED-IMAGE" in rules
    assert "COMPOSE-EXPOSED-SENSITIVE-PORT" in rules
    env_hits = [f for f in findings if f["rule_id"] == "COMPOSE-HARDCODED-ENV-SECRET"]
    assert len(env_hits) == 1  # `${API_TOKEN}` interpolation must NOT trigger
