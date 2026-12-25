"""Unit tests for sentinelx_core (scope, cli, http_safe)."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from sentinelx_core.cli import (
    EXIT_FINDINGS,
    EXIT_OK,
    EXIT_RUNTIME_ERROR,
    Finding,
    ToolReport,
    emit_report,
    exit_code_for_report,
    utc_now_iso,
)
from sentinelx_core.http_safe import safe_fetch
from sentinelx_core.scope import ScopeConfig, ScopeConfigError, ScopeViolation


def test_scope_allows_and_denies_domains_and_exclusions() -> None:
    cfg = ScopeConfig.from_dict(
        {
            "approved_domains": ["app.example.test", "*.staging.example.test"],
            "excluded_domains": ["payments.staging.example.test"],
            "excluded_paths": ["/admin/delete"],
            "approved_protocols": ["https"],
            "approved_ports": [443],
            "permitted_categories": ["http_headers"],
        }
    )
    cfg.check_url("https://app.example.test/api/v1", category="http_headers", require_authorized=True, authorized=True)
    cfg.check_url("https://web.staging.example.test/", category="http_headers", require_authorized=True, authorized=True)

    with pytest.raises(ScopeViolation):
        cfg.check_url("https://staging.example.test/")  # wildcard must not match apex
    with pytest.raises(ScopeViolation):
        cfg.check_url("https://payments.staging.example.test/")
    with pytest.raises(ScopeViolation):
        cfg.check_url("https://app.example.test/admin/delete")
    with pytest.raises(ScopeViolation):
        cfg.check_url("http://app.example.test/")
    with pytest.raises(ScopeViolation):
        cfg.check_url("https://app.example.test/", category="tls_inspect")
    with pytest.raises(ScopeViolation):
        cfg.check_url("https://app.example.test/", require_authorized=True, authorized=False)


def test_scope_ip_cidr_and_testing_window() -> None:
    cfg = ScopeConfig.from_dict(
        {
            "approved_ips": ["127.0.0.1"],
            "approved_cidrs": ["192.0.2.0/24"],
            "excluded_ips": ["192.0.2.5"],
            "testing_window": {"start_utc": "2026-01-01T00:00:00Z", "end_utc": "2026-12-31T23:59:59Z"},
        }
    )
    cfg.check_host("127.0.0.1")
    cfg.check_host("192.0.2.42")
    with pytest.raises(ScopeViolation):
        cfg.check_host("192.0.2.5")
    with pytest.raises(ScopeViolation):
        cfg.check_host("198.51.100.1")
    cfg.check_window(datetime(2026, 6, 1, tzinfo=timezone.utc))
    with pytest.raises(ScopeViolation):
        cfg.check_window(datetime(2027, 1, 1, tzinfo=timezone.utc))


def test_scope_invalid_config_errors() -> None:
    with pytest.raises(ScopeConfigError):
        ScopeConfig.from_dict({"approved_ports": [99999]})
    with pytest.raises(ScopeConfigError):
        ScopeConfig.from_dict({"approved_domains": ["bad*.example.com"]})
    with pytest.raises(ScopeConfigError):
        ScopeConfig.from_dict({"excluded_paths": ["no-leading-slash"]})
    with pytest.raises(ScopeConfigError):
        ScopeConfig.from_dict(
            {"testing_window": {"start_utc": "2026-05-02T00:00:00Z", "end_utc": "2026-05-01T00:00:00Z"}}
        )


def test_report_emit_and_exit_codes(tmp_path: Path) -> None:
    report = ToolReport(
        tool="demo",
        version="0.1.0",
        mode="passive-offline",
        target="sample",
        started_at=utc_now_iso(),
        finished_at=utc_now_iso(),
        findings=[
            Finding(
                rule_id="DEMO-1",
                title="Test finding",
                severity="medium",
                status="potential",
                target="sample",
                description="desc",
                remediation="fix",
            )
        ],
    )
    out = tmp_path / "r.json"
    emit_report(report, fmt="json", output_path=str(out))
    parsed = json.loads(out.read_text(encoding="utf-8"))
    assert parsed["summary"]["medium"] == 1
    assert exit_code_for_report(report, fail_on_findings=False) == EXIT_OK
    assert exit_code_for_report(report, fail_on_findings=True) == EXIT_FINDINGS
    report.errors.append("boom")
    assert exit_code_for_report(report, fail_on_findings=False) == EXIT_RUNTIME_ERROR


def test_safe_fetch_loopback_and_blocks_disallowed_method_and_redirect() -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/redir":
                self.send_response(302)
                self.send_header("Location", "https://external.example.invalid/steal")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("X-Test-Header", "ok")
            self.end_headers()
            self.wfile.write(b"hello")

        def log_message(self, format: str, *args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        scope = ScopeConfig.from_dict(
            {
                "approved_ips": ["127.0.0.1"],
                "approved_protocols": ["http"],
                "approved_ports": [port],
                "permitted_categories": ["http_headers"],
                "rate_limit": {"requests_per_second": 20, "burst": 5},
            }
        )
        resp = safe_fetch(
            f"http://127.0.0.1:{port}/",
            scope=scope,
            category="http_headers",
            authorized=True,
            method="GET",
        )
        assert resp.status == 200
        assert resp.header_first("x-test-header") == "ok"

        with pytest.raises(ScopeViolation):
            safe_fetch(
                f"http://127.0.0.1:{port}/",
                scope=scope,
                category="http_headers",
                authorized=False,
            )
        with pytest.raises(ScopeViolation):
            safe_fetch(
                f"http://127.0.0.1:{port}/",
                scope=scope,
                category="http_headers",
                authorized=True,
                method="POST",
            )
        with pytest.raises(ScopeViolation):
            safe_fetch(
                f"http://127.0.0.1:{port}/redir",
                scope=scope,
                category="http_headers",
                authorized=True,
                max_redirects=1,
            )
    finally:
        server.shutdown()
        server.server_close()
