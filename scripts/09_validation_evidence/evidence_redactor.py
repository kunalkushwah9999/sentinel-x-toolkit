#!/usr/bin/env python3
"""Redact sensitive tokens, cookies, headers, and PII from JSON/HAR/TXT evidence files.

Redacts:
- `Authorization` / `Proxy-Authorization` header values (preserves scheme like `Bearer`).
- `Cookie` / `Set-Cookie` values (preserves cookie names AND security attributes
  like `Secure; HttpOnly; SameSite=Strict` so header audits remain useful!).
- URL query parameters named `token`, `api_key`, `access_token`, `secret`, `password`, etc.
- JWTs, AWS access keys, GitHub/Slack tokens, email addresses, PEM private key blocks.
- Card-like numbers ONLY when they pass the Luhn checksum (cuts false positives on IDs!).

Never echoes raw redacted values to stdout or stderr.

Usage example:
    python3 scripts/09_validation_evidence/evidence_redactor.py \
        --input raw_evidence.json --output clean_evidence.json --stats-json stats.json

Limitations & false-positive notes:
- Pattern-based redaction cannot guarantee 100% removal of arbitrary free-text PII;
  always review sanitized evidence bundles before sharing externally.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sentinelx_core.cli import (
    EXIT_INPUT_ERROR,
    EXIT_RUNTIME_ERROR,
    atomic_write_text,
    configure_logging,
)

TOOL_NAME = "evidence_redactor"
TOOL_VERSION = "0.1.0"

SENSITIVE_HEADER_NAMES = {"authorization", "proxy-authorization", "x-api-key", "x-auth-token", "api-key"}
SENSITIVE_JSON_KEYS = {"password", "passwd", "secret", "client_secret", "api_key", "apikey", "access_token", "refresh_token", "id_token", "private_key", "session_id", "ssn"}
SENSITIVE_QUERY_KEYS = {"token", "access_token", "refresh_token", "api_key", "apikey", "key", "secret", "password", "auth", "sig", "signature"}

PEM_BLOCK_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b")
AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
GH_TOKEN_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}\b")
SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{20,}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*")


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def redact_cookie_header(value: str, stats: dict[str, int]) -> str:
    """Redact cookie values while preserving names and Set-Cookie attributes."""
    parts = [p.strip() for p in value.split(";")]
    out: list[str] = []
    attr_names = {"path", "domain", "expires", "max-age", "samesite", "secure", "httponly", "partitioned"}
    for idx, part in enumerate(parts):
        if "=" in part:
            k, _ = part.split("=", 1)
            if idx == 0 or k.strip().lower() not in attr_names:
                out.append(f"{k.strip()}=[REDACTED_COOKIE]")
                stats["cookies"] = stats.get("cookies", 0) + 1
            else:
                out.append(part)
        else:
            out.append(part)
    return "; ".join(out)


def redact_url_query(text: str, stats: dict[str, int]) -> str:
    if "?" not in text or not text.startswith(("http://", "https://", "/")):
        return text
    parsed = urlparse(text)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    changed = False
    new_pairs: list[tuple[str, str]] = []
    for k, v in pairs:
        if k.lower() in SENSITIVE_QUERY_KEYS and v:
            new_pairs.append((k, "[REDACTED_PARAM]"))
            stats["query_params"] = stats.get("query_params", 0) + 1
            changed = True
        else:
            new_pairs.append((k, v))
    if not changed:
        return text
    return urlunparse(parsed._replace(query=urlencode(new_pairs, safe="[]")))


def redact_string(text: str, stats: dict[str, int], *, redact_emails: bool = True) -> str:
    out = redact_url_query(text, stats)

    for label, pattern, token in (
        ("pem_keys", PEM_BLOCK_RE, "[REDACTED_PRIVATE_KEY]"),
        ("jwts", JWT_RE, "[REDACTED_JWT]"),
        ("aws_keys", AWS_KEY_RE, "[REDACTED_AWS_KEY]"),
        ("github_tokens", GH_TOKEN_RE, "[REDACTED_GH_TOKEN]"),
        ("slack_tokens", SLACK_TOKEN_RE, "[REDACTED_SLACK_TOKEN]"),
    ):
        out, n = pattern.subn(token, out)
        if n:
            stats[label] = stats.get(label, 0) + n

    def _bearer_sub(m: re.Match[str]) -> str:
        stats["auth_tokens"] = stats.get("auth_tokens", 0) + 1
        return f"{m.group(1)} [REDACTED_TOKEN]"

    out = BEARER_RE.sub(_bearer_sub, out)

    if redact_emails:
        out, n = EMAIL_RE.subn("[REDACTED_EMAIL]", out)
        if n:
            stats["emails"] = stats.get("emails", 0) + n

    def _card_sub(m: re.Match[str]) -> str:
        digits = re.sub(r"[ -]", "", m.group(0))
        if _luhn_valid(digits):
            stats["card_numbers"] = stats.get("card_numbers", 0) + 1
            return "[REDACTED_CARD]"
        return m.group(0)

    out = CARD_RE.sub(_card_sub, out)
    return out


def redact_obj(obj: Any, stats: dict[str, int], *, redact_emails: bool = True) -> Any:
    if isinstance(obj, dict):
        # Handle HAR-style {"name": "...", "value": "..."} header entries!
        if set(obj.keys()) >= {"name", "value"} and isinstance(obj.get("name"), str) and isinstance(obj.get("value"), str):
            h_low = obj["name"].strip().lower()
            cloned = dict(obj)
            if h_low in {"cookie", "set-cookie"}:
                cloned["value"] = redact_cookie_header(obj["value"], stats)
                return cloned
            if h_low in SENSITIVE_HEADER_NAMES:
                stats["headers"] = stats.get("headers", 0) + 1
                scheme = obj["value"].split()[0] if obj["value"].strip() and h_low == "authorization" and " " in obj["value"].strip() else ""
                cloned["value"] = f"{scheme} [REDACTED_HEADER]".strip()
                return cloned

        new_dict: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).strip().lower()
            if kl in {"cookie", "set-cookie"}:
                if isinstance(v, list):
                    new_dict[k] = [redact_cookie_header(str(x), stats) for x in v]
                else:
                    new_dict[k] = redact_cookie_header(str(v), stats)
            elif kl in SENSITIVE_HEADER_NAMES and isinstance(v, str):
                stats["headers"] = stats.get("headers", 0) + 1
                scheme = v.split()[0] if v.strip() and kl == "authorization" and " " in v.strip() else ""
                new_dict[k] = f"{scheme} [REDACTED_HEADER]".strip()
            elif kl in SENSITIVE_JSON_KEYS and isinstance(v, (str, int, float)):
                stats["sensitive_keys"] = stats.get("sensitive_keys", 0) + 1
                new_dict[k] = "[REDACTED_VALUE]"
            else:
                new_dict[k] = redact_obj(v, stats, redact_emails=redact_emails)
        return new_dict
    if isinstance(obj, list):
        return [redact_obj(item, stats, redact_emails=redact_emails) for item in obj]
    if isinstance(obj, str):
        return redact_string(obj, stats, redact_emails=redact_emails)
    return obj


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Redact tokens, cookies, headers, and PII from evidence files.")
    parser.add_argument("--input", required=True, help="Input JSON/HAR/TXT evidence file.")
    parser.add_argument("--output", help="Output path for redacted content (prints to stdout if omitted).")
    parser.add_argument("--stats-json", help="Optional path to write redaction count statistics JSON.")
    parser.add_argument("--keep-emails", action="store_true", help="Do not redact email addresses.")
    parser.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"), default="WARNING")
    parser.add_argument("--log-json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    in_path = Path(args.input)
    if not in_path.is_file():
        logger.error("Input file not found: %s", in_path)
        return EXIT_INPUT_ERROR

    stats: dict[str, int] = {}
    redact_emails = not args.keep_emails
    try:
        raw_text = in_path.read_text(encoding="utf-8")
        if in_path.suffix.lower() in {".json", ".har", ".sarif"}:
            data = json.loads(raw_text)
            cleaned = redact_obj(data, stats, redact_emails=redact_emails)
            rendered = json.dumps(cleaned, indent=2, ensure_ascii=False) + "\n"
        else:
            lines: list[str] = []
            for line in raw_text.splitlines():
                if line.lower().startswith(("cookie:", "set-cookie:")):
                    k, v = line.split(":", 1)
                    lines.append(f"{k}: {redact_cookie_header(v.strip(), stats)}")
                elif ":" in line and line.split(":", 1)[0].strip().lower() in SENSITIVE_HEADER_NAMES:
                    k, v = line.split(":", 1)
                    stats["headers"] = stats.get("headers", 0) + 1
                    kl = k.strip().lower()
                    scheme = v.strip().split()[0] if kl == "authorization" and " " in v.strip() else ""
                    lines.append(f"{k}: {f'{scheme} [REDACTED_HEADER]'.strip()}")
                else:
                    lines.append(redact_string(line, stats, redact_emails=redact_emails))
            rendered = "\n".join(lines) + ("\n" if raw_text.endswith("\n") else "")

        if args.output:
            atomic_write_text(args.output, rendered)
        else:
            sys.stdout.write(rendered)

        if args.stats_json:
            stats_payload = {
                "tool": TOOL_NAME,
                "version": TOOL_VERSION,
                "input": str(in_path),
                "total_redactions": sum(stats.values()),
                "counts": stats,
            }
            atomic_write_text(args.stats_json, json.dumps(stats_payload, indent=2) + "\n")
        return 0
    except json.JSONDecodeError as exc:
        logger.error("Invalid JSON evidence file: %s", exc)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
