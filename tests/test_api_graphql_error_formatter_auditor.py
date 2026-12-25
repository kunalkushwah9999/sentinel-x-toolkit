from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "api_graphql_error_formatter_auditor.py"


def test_detects_graphql_error_and_variable_logging_leaks(tmp_path: Path) -> None:
    f = tmp_path / "gql.ts"
    f.write_text(
        "\n".join(
            [
                "createYoga({ maskedErrors: false });",
                "const formatError = (e) => ({ trace: e.extensions.exception });",
                "logger.info('op', variables);",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(f), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {x["rule_id"] for x in json.loads(proc.stdout)["findings"]}
    assert {"GQL-ERR-MASKING-OFF", "GQL-ERR-STACKTRACE-RETURN", "GQL-LOG-RAW-VARIABLES"}.issubset(ids)
