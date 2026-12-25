from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "spring_express_middleware_order_auditor.py"


def test_detects_express_ordering_and_spring_misconfigs(tmp_path: Path) -> None:
    (tmp_path / "app.js").write_text(
        "\n".join(
            [
                "const app = express();",
                "app.set('trust proxy', true);",
                "app.use(express.static('.'));",
                "app.use(express.static('pub', { dotfiles: 'allow' }));",
                "app.get('/api/users', handler);",
                "app.use(requireAuth);",
            ]
        ),
        encoding="utf-8",
    )
    (tmp_path / "SecurityConfig.java").write_text(
        "http.csrf().disable().authorizeRequests().anyRequest().permitAll();\n",
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "MW-ORDER-ROUTE-BEFORE-SECURITY",
        "MW-TRUST-PROXY-UNBOUNDED",
        "MW-STATIC-DOTFILES-ALLOW",
        "MW-STATIC-ROOT-DIR",
        "MW-EXPRESS-NO-HELMET",
        "SPRING-CSRF-DISABLED",
        "SPRING-ANYREQUEST-PERMITALL",
    }.issubset(ids)
