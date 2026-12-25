from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "java_spring_web_security_auditor.py"


def test_detects_java_spring_security_findings(tmp_path: Path) -> None:
    (tmp_path / "Controller.java").write_text(
        "\n".join(
            [
                '@CrossOrigin(origins = "*")',
                "class C {",
                "  void f(InputStream is, String u) {",
                "    new ObjectInputStream(is).readObject();",
                '    jdbcTemplate.query("SELECT * FROM t WHERE x=" + u);',
                "    Runtime.getRuntime().exec(u);",
                "    restTemplate.getForObject(u, String.class);",
                "  }",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "application.properties").write_text("management.endpoints.web.exposure.include=*\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "JAVA-UNSAFE-DESER",
        "JAVA-SPRING-CORS-WILDCARD",
        "JAVA-SQL-CONCAT",
        "JAVA-CMD-EXEC",
        "JAVA-REST-TEMPLATE-DYNAMIC",
        "SPRING-ACTUATOR-EXPOSE-ALL",
    }.issubset(ids)
