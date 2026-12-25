#!/usr/bin/env python3
"""Static hardening auditor for OpenSSH `sshd_config` files.

Usage example:
    python3 scripts/03_network_tls/ssh_config_hardener.py --input sshd_config --format json

Limitations & false-positive notes:
- Evaluates global directives only; `Match` conditional blocks and `Include`
  files are flagged for manual review rather than evaluated dynamically.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_RUNTIME_ERROR,
    Finding,
    ToolReport,
    add_common_args,
    configure_logging,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)

TOOL_NAME = "ssh_config_hardener"
TOOL_VERSION = "0.1.0"

WEAK_KEX = ("diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1")
WEAK_CIPHERS = ("3des-cbc", "arcfour", "arcfour128", "arcfour256", "aes128-cbc", "aes192-cbc", "aes256-cbc")
WEAK_MACS = ("hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96")


def parse_sshd_config(text: str) -> tuple[dict[str, str], bool]:
    settings: dict[str, str] = {}
    has_match_or_include = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        key = parts[0].lower()
        val = parts[1].strip() if len(parts) > 1 else ""
        if key in {"match", "include"}:
            has_match_or_include = True
            break  # Stop global parsing before Match block
        # OpenSSH applies first-obtained value for most directives.
        settings.setdefault(key, val)
    return settings, has_match_or_include


def audit_sshd(text: str, target: str) -> ToolReport:
    started = utc_now_iso()
    cfg, has_conditional = parse_sshd_config(text)
    findings: list[Finding] = []

    def check_bool(key: str, bad_value: str, rule_id: str, title: str, sev: str, rem: str, cwe: str = "CWE-16") -> None:
        val = cfg.get(key, "").lower()
        if val == bad_value:
            findings.append(
                Finding(
                    rule_id=rule_id,
                    title=title,
                    severity=sev,
                    status="verified",
                    target=target,
                    description=f"Observed `{key} {cfg[key]}`.",
                    remediation=rem,
                    cwe=cwe,
                    confidence="high",
                )
            )

    check_bool("permitrootlogin", "yes", "SSH-ROOT-LOGIN", "Direct root SSH login enabled", "high", "Set `PermitRootLogin no` and use sudo from named accounts.", "CWE-250")
    check_bool("passwordauthentication", "yes", "SSH-PASSWORD-AUTH", "SSH password authentication enabled", "medium", "Disable password auth (`PasswordAuthentication no`) and enforce key/SSO/MFA auth.", "CWE-287")
    check_bool("permitemptypasswords", "yes", "SSH-EMPTY-PASSWORDS", "PermitEmptyPasswords is enabled", "critical", "Set `PermitEmptyPasswords no` immediately.", "CWE-287")
    check_bool("x11forwarding", "yes", "SSH-X11-FORWARDING", "X11Forwarding is enabled", "low", "Set `X11Forwarding no` unless required.", "CWE-16")
    check_bool("allowagentforwarding", "yes", "SSH-AGENT-FORWARDING", "AllowAgentForwarding is enabled", "low", "Set `AllowAgentForwarding no` unless needed.", "CWE-16")
    check_bool("ignorerhosts", "no", "SSH-RHOSTS-ALLOWED", "IgnoreRhosts is disabled", "medium", "Set `IgnoreRhosts yes`.", "CWE-287")

    proto = cfg.get("protocol", "")
    if proto and "1" in proto.split(","):
        findings.append(
            Finding(
                rule_id="SSH-PROTOCOL-V1",
                title="Deprecated SSH Protocol 1 configured",
                severity="critical",
                status="verified",
                target=target,
                description=f"Observed `Protocol {proto}`.",
                remediation="Use SSH Protocol 2 only.",
                cwe="CWE-327",
                confidence="high",
            )
        )

    if "maxauthtries" in cfg:
        try:
            tries = int(cfg["maxauthtries"])
            if tries > 4:
                findings.append(
                    Finding(
                        rule_id="SSH-HIGH-MAX-AUTH-TRIES",
                        title=f"MaxAuthTries ({tries}) exceeds hardened baseline (<=4)",
                        severity="low",
                        status="verified",
                        target=target,
                        description="High MaxAuthTries allows more authentication attempts per connection.",
                        remediation="Set `MaxAuthTries 3` or `4`.",
                        cwe="CWE-307",
                        confidence="high",
                    )
                )
        except ValueError:
            pass

    for directive, weak_set, rule_id in (
        ("kexalgorithms", WEAK_KEX, "SSH-WEAK-KEX"),
        ("ciphers", WEAK_CIPHERS, "SSH-WEAK-CIPHER"),
        ("macs", WEAK_MACS, "SSH-WEAK-MAC"),
    ):
        raw_val = cfg.get(directive, "")
        if not raw_val:
            continue
        items = [x.strip().lower() for x in raw_val.lstrip("+-^").split(",") if x.strip()]
        bad = [x for x in items if x in weak_set]
        if bad:
            findings.append(
                Finding(
                    rule_id=rule_id,
                    title=f"Deprecated algorithm(s) enabled in {directive}",
                    severity="medium",
                    status="verified",
                    target=target,
                    description=f"Weak entries found: {bad}.",
                    remediation="Remove legacy SHA-1/MD5/CBC/3DES/RC4 algorithms and prefer modern AEAD/curve25519 suites.",
                    cwe="CWE-327",
                    confidence="high",
                )
            )

    if has_conditional:
        findings.append(
            Finding(
                rule_id="SSH-MANUAL-MATCH-REVIEW",
                title="Config contains Match/Include blocks requiring manual review",
                severity="info",
                status="potential",
                target=target,
                description="Overrides inside `Match` or included drop-in files are not merged in offline single-file mode.",
                remediation="Inspect effective config using `sshd -T` on the target host.",
                confidence="high",
            )
        )

    return ToolReport(
        tool=TOOL_NAME,
        version=TOOL_VERSION,
        mode="passive-offline",
        target=target,
        started_at=started,
        finished_at=utc_now_iso(),
        findings=findings,
        metadata={"directives_parsed": len(cfg), "has_match_or_include": has_conditional},
        limitations=[
            "Does not evaluate OpenSSH default values when directives are omitted.",
            "Does not merge `Include` drop-ins or `Match` blocks.",
        ],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit OpenSSH sshd_config hardening offline.")
    parser.add_argument("--input", required=True, help="Path to sshd_config file.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("Config file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        report = audit_sshd(path.read_text(encoding="utf-8"), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
