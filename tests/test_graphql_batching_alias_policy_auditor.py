from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "graphql_batching_alias_policy_auditor.py"


def test_flags_risky_graphql_config_and_clean_config(tmp_path: Path) -> None:
    bad = tmp_path / "server.ts"
    bad.write_text(
        "\n".join(
            [
                "const server = new ApolloServer({",
                "  introspection: true,",
                "  allowBatchedHttpRequests: true,",
                "  playground: true,",
                "  includeStacktraceInErrorResponses: true,",
                "});",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(bad), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "GQL-CFG-INTROSPECTION-ON",
        "GQL-CFG-BATCHING-ON",
        "GQL-CFG-PLAYGROUND-ON",
        "GQL-CFG-STACKTRACE-ON",
        "GQL-CFG-NO-COMPLEXITY-LIMIT",
    }.issubset(ids)

    good = tmp_path / "server_safe.ts"
    good.write_text("new ApolloServer({ introspection: false, validationRules: [depthLimit(5)] });\n", encoding="utf-8")
    proc2 = subprocess.run([sys.executable, str(SCRIPT), "--input", str(good), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc2.returncode == 0
    assert json.loads(proc2.stdout)["findings"] == []
