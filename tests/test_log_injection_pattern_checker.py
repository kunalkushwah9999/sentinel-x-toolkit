from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/08_source_deps_secrets/log_injection_pattern_checker.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_flags_sensitive_logging_and_unsanitized_log_injection(tmp_path: Path) -> None:
    py = tmp_path / "app.py"
    py.write_text(
        "\n".join([
            "def login(logger, request, password):",
            "    logger.info(f'Failed login for {request.args}')",
            "    logger.error('pw=%s', password)",
            "    logger.info(f'Safe={request.args.replace(chr(10), \"\")}')",
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(py), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    findings = json.loads(res.stdout)["findings"]
    rules = {f["rule_id"] for f in findings}
    assert rules == {"LOG-INJECTION-UNSANITIZED", "LOG-SENSITIVE-DATA"}
    assert not any(":4" in f["target"] for f in findings)
