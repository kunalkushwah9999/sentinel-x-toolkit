"""Tests for scripts/07_cloud_infra/dockerfile_security_linter.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("dockerfile_security_linter", ROOT / "scripts/07_cloud_infra/dockerfile_security_linter.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_dockerfile_flags_risks_and_redacts_env(tmp_path: Path) -> None:
    secret_val = "HardcodedDockerSecretValue99"
    df = tmp_path / "Dockerfile"
    df.write_text(
        f"""
        FROM python:latest
        ENV API_SECRET={secret_val}
        ADD https://example.test/tool.tar.gz /tmp/
        RUN curl -fsSL https://example.test/install.sh | sh && chmod 777 /app
        EXPOSE 22
        USER root
        """,
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    rc = MOD.main(["--input", str(df), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    raw = out.read_text(encoding="utf-8")
    assert secret_val not in raw
    rules = {f["rule_id"] for f in json.loads(raw)["findings"]}
    assert "DOCKER-UNPINNED-LATEST" in rules
    assert "DOCKER-SECRET-ENV-ARG" in rules
    assert "DOCKER-ADD-REMOTE-URL" in rules
    assert "DOCKER-CURL-PIPE-SHELL" in rules
    assert "DOCKER-CHMOD-777" in rules
    assert "DOCKER-EXPOSE-SSH" in rules
    assert "DOCKER-ROOT-USER" in rules
