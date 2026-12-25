from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "nextjs_react_server_action_auditor.py"


def test_detects_server_action_xss_public_secret_and_redirect(tmp_path: Path) -> None:
    act = tmp_path / "actions.tsx"
    act.write_text(
        "\n".join(
            [
                "'use server';",
                "export async function update(formData) {",
                "  const key = process.env.NEXT_PUBLIC_STRIPE_SECRET;",
                "  redirect(formData.get('next'));",
                "  return <div dangerouslySetInnerHTML={{ __html: key }} />;",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    cfg = tmp_path / "next.config.mjs"
    cfg.write_text("export default { images: { remotePatterns: [{ hostname: '**' }] } };\n", encoding="utf-8")

    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(tmp_path), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "NEXT-SERVER-ACTION-NO-AUTH",
        "NEXT-SERVER-ACTION-NO-VALIDATION",
        "NEXT-PUBLIC-SECRET-NAME",
        "NEXT-DYNAMIC-REDIRECT",
        "REACT-DANGEROUSLY-SET-HTML",
        "NEXT-IMAGE-WILDCARD-REMOTE",
    }.issubset(ids)
