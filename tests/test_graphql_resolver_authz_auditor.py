from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "13_web_api_elite" / "graphql_resolver_authz_auditor.py"


def test_detects_unauth_mutation_raw_args_and_id_scope(tmp_path: Path) -> None:
    bad = tmp_path / "resolvers.ts"
    bad.write_text(
        "\n".join(
            [
                "export const resolvers = {",
                "  Mutation: {",
                "    updateAccount: async (parent, args, ctx) => {",
                "      const id = args.accountId;",
                "      return Account.update({ id }, args.input);",
                "    }",
                "  }",
                "};",
            ]
        ),
        encoding="utf-8",
    )
    proc = subprocess.run([sys.executable, str(SCRIPT), "--input", str(bad), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc.returncode == 1
    ids = {f["rule_id"] for f in json.loads(proc.stdout)["findings"]}
    assert {
        "GQL-RESOLVER-MUTATION-NO-AUTH",
        "GQL-RESOLVER-RAW-ARGS-ORM",
        "GQL-RESOLVER-ID-NO-OWNER-SCOPE",
    }.issubset(ids)

    good = tmp_path / "resolvers_ok.ts"
    good.write_text(
        "export const resolvers = { Mutation: { deleteSelf: async (parent, args, ctx) => { requireAuth(ctx.user); return User.delete(ctx.user.id); } } };\n",
        encoding="utf-8",
    )
    proc2 = subprocess.run([sys.executable, str(SCRIPT), "--input", str(good), "--format", "json", "--fail-on-findings"], capture_output=True, text=True)
    assert proc2.returncode == 0
    assert json.loads(proc2.stdout)["findings"] == []
