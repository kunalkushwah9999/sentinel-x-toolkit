from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/04_api_openapi/grpc_proto_security_linter.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False)


def test_lints_proto_rpcs_repeated_and_sensitive_fields(tmp_path: Path) -> None:
    proto = tmp_path / "service.proto"
    proto.write_text(
        "\n".join([
            'syntax = "proto3";',
            "import \"grpc.reflection.v1alpha\";",
            "service AdminService {",
            "  rpc GrantRole (RoleReq) returns (RoleResp);",
            "}",
            "message RoleReq {",
            "  repeated string role_ids = 1;",
            "  string password_hash = 2;",
            "}",
        ]),
        encoding="utf-8",
    )
    res = _run("--input", str(proto), "--format", "json", "--fail-on-findings")
    assert res.returncode == 1
    rules = {f["rule_id"] for f in json.loads(res.stdout)["findings"]}
    assert {"GRPC-REFLECTION-REF", "GRPC-PRIVILEGED-RPC", "GRPC-UNBOUNDED-REPEATED", "GRPC-SENSITIVE-FIELD", "GRPC-NO-VALIDATION-IMPORT"} <= rules
