from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "aspnet_dotnet_web_security_auditor.py"


def test_detects_aspnet_dotnet_findings(tmp_path: Path) -> None:
    (tmp_path / "Startup.cs").write_text(
        "\n".join(
            [
                "new BinaryFormatter();",
                'db.FromSqlRaw($"SELECT * FROM Users WHERE Name={name}");',
                "builder.AllowAnyOrigin().AllowCredentials();",
                "builder.SetIsOriginAllowed(_ => true);",
                "handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "Web.config").write_text('<compilation debug="true" /><customErrors mode="Off" />\n', encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "DOTNET-UNSAFE-DESER",
        "DOTNET-EF-RAW-SQL-INTERP",
        "DOTNET-CORS-ORIGIN-CREDS",
        "DOTNET-CORS-ALLOW-ALL-CREDS",
        "DOTNET-TLS-BYPASS",
        "DOTNET-DEBUG-COMPILATION",
        "DOTNET-CUSTOM-ERRORS-OFF",
    }.issubset(ids)
