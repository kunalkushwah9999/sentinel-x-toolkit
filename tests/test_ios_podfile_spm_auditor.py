"""Tests for scripts/12_mobile_security/ios_podfile_spm_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("ios_podfile_spm_auditor", ROOT / "scripts/12_mobile_security/ios_podfile_spm_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_podfile_and_swiftpm_audits(tmp_path: Path) -> None:
    pf = tmp_path / "Podfile"
    pf.write_text(
        "\n".join(
            [
                "source 'http://insecure.specs.test/repo.git'",
                "pod 'AFNetworking'",
                "pod 'Demo', :git => 'http://git.example.test/demo.git', :branch => 'main'",
            ]
        ),
        encoding="utf-8",
    )
    out1 = tmp_path / "pod.json"
    assert MOD.main(["--input", str(pf), "--format", "json", "--output", str(out1), "--fail-on-findings"]) == 1
    rules1 = {f["rule_id"] for f in json.loads(out1.read_text(encoding="utf-8"))["findings"]}
    assert "IOS-DEP-HTTP-SOURCE" in rules1
    assert "IOS-DEP-UNPINNED-POD" in rules1
    assert "IOS-DEP-HTTP-GIT" in rules1
    assert "IOS-DEP-MUTABLE-BRANCH" in rules1

    spm = tmp_path / "Package.resolved"
    spm.write_text(
        json.dumps({"version": 2, "pins": [{"identity": "pkg", "location": "http://example.test/pkg.git", "state": {"branch": "dev"}}]}),
        encoding="utf-8",
    )
    out2 = tmp_path / "spm.json"
    assert MOD.main(["--input", str(spm), "--format", "json", "--output", str(out2), "--fail-on-findings"]) == 1
    rules2 = {f["rule_id"] for f in json.loads(out2.read_text(encoding="utf-8"))["findings"]}
    assert "IOS-SPM-HTTP-URL" in rules2
    assert "IOS-SPM-NO-REVISION" in rules2
    assert "IOS-SPM-BRANCH-TRACK" in rules2
