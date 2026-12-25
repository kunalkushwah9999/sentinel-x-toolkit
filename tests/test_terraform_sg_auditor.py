"""Tests for scripts/07_cloud_infra/terraform_sg_auditor.py."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("terraform_sg_auditor", ROOT / "scripts/07_cloud_infra/terraform_sg_auditor.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_tf_sg_detects_open_all_and_sensitive_ports(tmp_path: Path) -> None:
    tf = tmp_path / "sg.tf"
    tf.write_text(
        """
resource "aws_security_group" "web" {
  name = "web-sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port        = 443
    to_port          = 443
    protocol         = "tcp"
    ipv6_cidr_blocks = ["::/0"]
    description      = "Public HTTPS"
  }
}

resource "aws_vpc_security_group_ingress_rule" "all_open" {
  ip_protocol = "-1"
  cidr_ipv4   = "0.0.0.0/0"
}
""",
        encoding="utf-8",
    )
    out = tmp_path / "sg.json"
    rc = MOD.main(["--input", str(tf), "--format", "json", "--output", str(out), "--fail-on-findings"])
    assert rc == 1
    rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
    assert "TF-SG-OPEN-SENSITIVE-PORT" in rules
    assert "TF-SG-PUBLIC-WEB" in rules
    assert "TF-SG-OPEN-ALL-PORTS" in rules
    assert "TF-SG-MISSING-DESC" in rules
