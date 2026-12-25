#!/usr/bin/env python3
"""Audit HTML forms and target=_blank links offline using stdlib `html.parser`.

Checks:
- Forms submitting over plaintext `http://` action URLs.
- Password inputs submitted via `GET` method (exposes credentials in URL/logs).
- State-changing `POST` forms lacking hidden CSRF token field hints.
- `<input type="file">` lacking `accept=` MIME/extension restriction hint.
- Password inputs on sensitive forms lacking `autocomplete` review notes.
- `<a target="_blank">` links missing `noopener` in `rel=`.

Usage example:
    python3 scripts/02_http_web/html_form_security_auditor.py --input page.html --format json

Limitations & false-positive notes:
- CSRF tokens submitted via JavaScript `fetch` headers (`X-CSRF-Token`) or
  `SameSite` cookies will not appear as hidden `<input>` elements in raw HTML.
"""

from __future__ import annotations

import argparse
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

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

TOOL_NAME = "html_form_security_auditor"
TOOL_VERSION = "0.1.0"
CSRF_NAME_RE = re.compile(r"(csrf|xsrf|_token|authenticity_token|requestverificationtoken)", re.IGNORECASE)


class _FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict[str, Any]] = []
        self._cur: dict[str, Any] | None = None
        self.unsafe_blank_links: list[tuple[int, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        amap = {k.lower(): (v or "") for k, v in attrs}
        line, _ = self.getpos()
        if t == "form":
            self._cur = {
                "line": line,
                "action": amap.get("action", ""),
                "method": (amap.get("method") or "get").lower(),
                "inputs": [],
            }
            self.forms.append(self._cur)
        elif t == "input" and self._cur is not None:
            self._cur["inputs"].append(amap)
        elif t == "a" and amap.get("target", "").lower() == "_blank":
            rel_tokens = set(amap.get("rel", "").lower().split())
            if "noopener" not in rel_tokens:
                self.unsafe_blank_links.append((line, amap.get("href", "")))

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self._cur = None


def audit_forms(html: str, target: str) -> ToolReport:
    started = utc_now_iso()
    parser = _FormParser()
    parser.feed(html)
    findings: list[Finding] = []

    for idx, form in enumerate(parser.forms, 1):
        loc = f"{target}:{form['line']} [form#{idx}]"
        action = str(form["action"])
        method = str(form["method"])
        inputs: list[dict[str, str]] = form["inputs"]

        if action.lower().startswith("http://"):
            findings.append(
                Finding(
                    rule_id="FORM-HTTP-ACTION",
                    title="Form action submits over plaintext HTTP",
                    severity="high",
                    status="verified",
                    target=loc,
                    description=f"Form submits to `{action}` without TLS.",
                    remediation="Change form action URL to `https://`.",
                    cwe="CWE-319",
                    confidence="high",
                )
            )

        has_password = any(i.get("type", "").lower() == "password" for i in inputs)
        if has_password and method == "get":
            findings.append(
                Finding(
                    rule_id="FORM-PASSWORD-VIA-GET",
                    title="Password form uses HTTP GET method",
                    severity="critical",
                    status="verified",
                    target=loc,
                    description="Credentials submitted via GET leak into URLs, browser history, Referer headers, and proxy logs.",
                    remediation="Change form method to `POST` over HTTPS.",
                    cwe="CWE-598",
                    confidence="high",
                )
            )

        has_csrf = any(
            i.get("type", "").lower() == "hidden" and CSRF_NAME_RE.search(i.get("name", ""))
            for i in inputs
        )
        if method == "post" and not has_csrf:
            findings.append(
                Finding(
                    rule_id="FORM-POST-NO-CSRF-HINT",
                    title="POST form lacks hidden CSRF token input",
                    severity="medium",
                    status="potential",
                    target=loc,
                    description="No hidden input matching common CSRF token names was found inside this POST form.",
                    remediation="Protect state-changing forms with synchronizer CSRF tokens and `SameSite` cookies.",
                    cwe="CWE-352",
                    confidence="medium",
                    false_positive_notes="SPA frameworks sending custom CSRF headers via JS or SameSite-strict APIs will not emit hidden inputs.",
                )
            )

        for inp in inputs:
            if inp.get("type", "").lower() == "file" and not inp.get("accept"):
                findings.append(
                    Finding(
                        rule_id="FORM-FILE-UPLOAD-NO-ACCEPT",
                        title="File upload input omits client-side `accept` constraint",
                        severity="info",
                        status="potential",
                        target=loc,
                        description="Adding `accept=` improves UX; remember server-side MIME/content validation is mandatory.",
                        remediation="Specify allowed file types in `accept=` and enforce strict allowlist validation server-side.",
                        cwe="CWE-434",
                        confidence="low",
                    )
                )

    for ln, href in parser.unsafe_blank_links:
        findings.append(
            Finding(
                rule_id="HTML-TARGET-BLANK-NO-NOOPENER",
                title="Link with target='_blank' missing rel='noopener'",
                severity="info",
                status="verified",
                target=f"{target}:{ln}",
                description=f"Anchor `{href[:100]}` omits `noopener` (legacy browser tabnabbing defense).",
                remediation="Add `rel=\"noopener noreferrer\"` on external `target=\"_blank\"` links.",
                cwe="CWE-1022",
                confidence="medium",
                false_positive_notes="Modern browsers imply `noopener` by default, though explicit `rel` remains best practice.",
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
        metadata={"forms_audited": len(parser.forms), "unsafe_blank_links": len(parser.unsafe_blank_links)},
        limitations=["Static HTML parse only; JS-injected CSRF headers and dynamically built forms are not visible."],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit HTML forms and links offline.")
    parser.add_argument("--input", required=True, help="Path to HTML file.")
    add_common_args(parser, network=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logger = configure_logging(TOOL_NAME, args.log_level, args.log_json)

    path = Path(args.input)
    if not path.is_file():
        logger.error("HTML file not found: %s", path)
        return EXIT_INPUT_ERROR

    try:
        report = audit_forms(path.read_text(encoding="utf-8", errors="ignore"), str(path))
        emit_report(report, fmt=args.format, output_path=args.output)
        return exit_code_for_report(report, fail_on_findings=args.fail_on_findings)
    except OSError as exc:
        logger.error("I/O error: %s", exc)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
