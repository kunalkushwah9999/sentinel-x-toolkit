"""Tests for scripts/08_source_deps_secrets/dependency_manifest_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("dependency_manifest_auditor", ROOT / "scripts/08_source_deps_secrets/dependency_manifest_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_requirements_audit_and_osv_payload(tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text(
        "\n".join(
            [
                "requests==2.31.0",
                "flask>=2.0",
                "pytest",
                "mytool @ git+https://github.com/example/mytool.git@main",
                "requests==2.31.0",
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "report.json"
    osv = tmp_path / "osv.json"
    rc = MOD.main(["--input", str(req), "--emit-osv-queries", str(osv), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "DEP-UNPINNED-RANGE" in rules
    assert "DEP-UNCONSTRAINED" in rules
    assert "DEP-DIRECT-URL-SOURCE" in rules
    assert "DEP-DUPLICATE" in rules
    assert "DEP-MISSING-HASH" in rules

    queries = json.loads(osv.read_text(encoding="utf-8"))["queries"]
    assert queries[0] == {"package": {"name": "requests", "ecosystem": "PyPI"}, "version": "2.31.0"}


def test_package_json_audit(tmp_path: Path) -> None:
    pkg = tmp_path / "package.json"
    pkg.write_text(json.dumps({"dependencies": {"lodash": "4.17.21", "express": "^4.18.0"}}), encoding="utf-8")
    out = tmp_path / "npm.json"
    rc = MOD.main(["--input", str(pkg), "--format", "json", "--output", str(out)])
    assert rc == 0
    assert json.loads(out.read_text(encoding="utf-8"))["metadata"]["pinned_count"] == 1
