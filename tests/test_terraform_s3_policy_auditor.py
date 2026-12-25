"""Tests for scripts/07_cloud_infra/terraform_s3_policy_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("terraform_s3_policy_auditor", ROOT / "scripts/07_cloud_infra/terraform_s3_policy_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_tf_s3_correlation_and_findings(tmp_path: Path) -> None:
    tf = tmp_path / "s3.tf"
    tf.write_text(
        """
resource "aws_s3_bucket" "data" {
  bucket = "acme-data"
  acl    = "public-read"
}

resource "aws_s3_bucket_public_access_block" "data_pab" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = false
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "data_pol" {
  bucket = aws_s3_bucket.data.id
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "*" }]
  })
}
""",
        encoding="utf-8",
    )
    out = tmp_path / "s3.json"
    rc = MOD.main(["--input", str(tf), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "TF-S3-PUBLIC-ACL" in rules
    assert "TF-S3-PAB-INCOMPLETE" in rules
    assert "TF-S3-MISSING-ENCRYPTION" in rules
    assert "TF-S3-MISSING-VERSIONING" in rules
    assert "TF-S3-NO-TLS-POLICY" in rules
