from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "spring_spel_ognl_el_sink_auditor.py"


def test_detects_jvm_expression_sinks(tmp_path: Path) -> None:
    (tmp_path / "Eval.java").write_text(
        "\n".join(
            [
                "new SpelExpressionParser().parseExpression(userExpr);",
                "Ognl.getValue(expr, ctx);",
                "new GroovyShell().evaluate(code);",
                "new Template(\"t\", new StringReader(s), cfg);",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {"JVM-SPEL-UNSAFE-EVAL", "JVM-OGNL-EVAL", "JVM-GROOVY-EVAL", "JVM-FREEMARKER-VELOCITY"}.issubset(ids)
