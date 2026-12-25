"""Tests for scripts/07_cloud_infra/aws_iam_policy_linter.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("aws_iam_policy_linter", ROOT / "scripts/07_cloud_infra/aws_iam_policy_linter.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_iam_policy_flags_risks(tmp_path: Path) -> None:
    pol = tmp_path / "policy.json"
    pol.write_text(
        json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Sid": "Admin", "Effect": "Allow", "Action": "*", "Resource": "*"},
                    {"Sid": "PublicS3", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"},
                    {"Sid": "NotAct", "Effect": "Allow", "NotAction": ["iam:DeleteUser"], "NotResource": ["arn:aws:s3:::safe"]},
                    {"Sid": "PassRole", "Effect": "Allow", "Action": ["iam:PassRole", "secretsmanager:GetSecretValue"], "Resource": "*"},
                ],
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "iam.json"
    rc = MOD.main(["--input", str(pol), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "IAM-FULL-ADMIN" in rules
    assert "IAM-PUBLIC-PRINCIPAL" in rules
    assert "IAM-ALLOW-NOTACTION" in rules
    assert "IAM-ALLOW-NOTRESOURCE" in rules
    assert "IAM-PRIVESC-ACTION" in rules
    assert "IAM-SENSITIVE-WILDCARD-RESOURCE" in rules


def test_iam_least_privilege_passes(tmp_path: Path) -> None:
    pol = tmp_path / "ok.json"
    pol.write_text(
        json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": {
                    "Sid": "ReadOnePrefix",
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::my-bucket/reports/*",
                },
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "iam_ok.json"
    assert MOD.main(["--input", str(pol), "--format", "json", "--output", str(out), "--fail-on-findings"]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["findings"] == []
