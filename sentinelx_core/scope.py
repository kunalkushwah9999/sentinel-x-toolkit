"""Central scope validation, authorization gating, and rate limiting.

Safety model:
- Listing a domain or IP in a scope file does NOT itself prove authorization.
- Active network requests require BOTH:
    1) Target explicitly matching an approved scope entry (and no exclusion).
    2) Explicit operator confirmation flag (`authorized=True`, via CLI flag
       `--confirm-authorized`).
- Redirects or discovered third-party domains are never auto-approved.
"""

from __future__ import annotations

import ipaddress
import json
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


class ScopeViolation(ValueError):
    """Raised when a target or action falls outside authorized scope."""


class ScopeConfigError(ValueError):
    """Raised when a scope configuration file is malformed or invalid."""


def _parse_iso_utc(raw: str, field_name: str) -> datetime:
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ScopeConfigError(f"Invalid ISO-8601 timestamp for {field_name}: {raw!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _normalize_host(value: str) -> str:
    host = value.strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host


def _host_matches_pattern(host: str, pattern: str) -> bool:
    norm_host = _normalize_host(host)
    norm_pat = _normalize_host(pattern)
    if not norm_host or not norm_pat:
        return False
    if norm_pat.startswith("*."):
        suffix = norm_pat[2:]
        return bool(suffix) and norm_host.endswith("." + suffix) and norm_host != suffix
    return norm_host == norm_pat


def _is_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(_normalize_host(value))
    except ValueError:
        return None


def _parse_network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None


@dataclass(frozen=True)
class RateLimit:
    requests_per_second: float = 2.0
    burst: int = 2

    def validate(self) -> None:
        if self.requests_per_second <= 0:
            raise ScopeConfigError("rate_limit.requests_per_second must be > 0")
        if self.burst < 1:
            raise ScopeConfigError("rate_limit.burst must be >= 1")


class TokenBucketLimiter:
    """Thread-safe token-bucket rate limiter for low-impact active checks."""

    def __init__(self, rate_limit: RateLimit) -> None:
        rate_limit.validate()
        self._rate = rate_limit.requests_per_second
        self._capacity = float(rate_limit.burst)
        self._tokens = float(rate_limit.burst)
        self._updated = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self) -> None:
        while True:
            with self._lock:
                now = time.monotonic()
                elapsed = max(0.0, now - self._updated)
                self._updated = now
                self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                wait_s = (1.0 - self._tokens) / self._rate
            time.sleep(min(wait_s, 1.0))


@dataclass(frozen=True)
class ScopeConfig:
    approved_domains: tuple[str, ...] = ()
    approved_ips: tuple[str, ...] = ()
    approved_cidrs: tuple[str, ...] = ()
    approved_ports: tuple[int, ...] = (80, 443)
    approved_protocols: tuple[str, ...] = ("https",)
    permitted_categories: tuple[str, ...] = ("passive",)
    excluded_domains: tuple[str, ...] = ()
    excluded_ips: tuple[str, ...] = ()
    excluded_paths: tuple[str, ...] = ()
    rate_limit: RateLimit = field(default_factory=RateLimit)
    connect_timeout_seconds: float = 5.0
    request_timeout_seconds: float = 10.0
    window_start_utc: datetime | None = None
    window_end_utc: datetime | None = None
    approved_test_accounts: tuple[dict[str, str], ...] = ()
    notes: str = ""

    def validate(self) -> list[str]:
        """Validate scope policy and return a list of non-fatal warnings."""
        warnings: list[str] = []
        if not (self.approved_domains or self.approved_ips or self.approved_cidrs):
            warnings.append("No approved_domains, approved_ips, or approved_cidrs configured (passive-only).")

        for domain in (*self.approved_domains, *self.excluded_domains):
            norm = _normalize_host(domain)
            if not norm or "/" in norm or " " in norm:
                raise ScopeConfigError(f"Invalid domain entry: {domain!r}")
            if norm.count("*") > 1 or ("*" in norm and not norm.startswith("*.")):
                raise ScopeConfigError(f"Unsupported wildcard domain pattern: {domain!r}")

        for ip_raw in (*self.approved_ips, *self.excluded_ips):
            if _is_ip(ip_raw) is None:
                raise ScopeConfigError(f"Invalid IP address entry: {ip_raw!r}")

        for cidr in self.approved_cidrs:
            if _parse_network(cidr) is None:
                raise ScopeConfigError(f"Invalid CIDR entry: {cidr!r}")

        for port in self.approved_ports:
            if not isinstance(port, int) or not (1 <= port <= 65535):
                raise ScopeConfigError(f"Invalid port: {port!r}")

        for proto in self.approved_protocols:
            if proto.lower() not in {"http", "https", "tls", "tcp"}:
                raise ScopeConfigError(f"Unsupported protocol in approved_protocols: {proto!r}")

        self.rate_limit.validate()
        if self.connect_timeout_seconds <= 0 or self.request_timeout_seconds <= 0:
            raise ScopeConfigError("Timeouts must be > 0 seconds")
        if self.rate_limit.requests_per_second > 20:
            warnings.append("requests_per_second exceeds 20; verify low-impact authorization.")

        if self.window_start_utc and self.window_end_utc:
            if self.window_end_utc <= self.window_start_utc:
                raise ScopeConfigError("window_end_utc must be after window_start_utc")

        for path_prefix in self.excluded_paths:
            if not path_prefix.startswith("/"):
                raise ScopeConfigError(f"Excluded path must start with '/': {path_prefix!r}")

        overlap = set(map(_normalize_host, self.approved_domains)) & set(
            map(_normalize_host, self.excluded_domains)
        )
        if overlap:
            warnings.append(f"Domains appear in both approved and excluded lists: {sorted(overlap)}")

        for acct in self.approved_test_accounts:
            if "password" in {k.lower() for k in acct.keys()} or "token" in {k.lower() for k in acct.keys()}:
                warnings.append("Test account entry contains a credential-like key; prefer env var references.")

        return warnings

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScopeConfig":
        if not isinstance(data, dict):
            raise ScopeConfigError("Scope policy root must be a JSON object")

        def _as_str_tuple(key: str, default: tuple[str, ...] = ()) -> tuple[str, ...]:
            raw_val = data.get(key, default)
            if not isinstance(raw_val, (list, tuple)):
                raise ScopeConfigError(f"{key} must be a JSON array")
            return tuple(str(x) for x in raw_val)

        def _as_port_tuple(key: str, default: tuple[int, ...] = (80, 443)) -> tuple[int, ...]:
            raw_val = data.get(key, default)
            if not isinstance(raw_val, (list, tuple)):
                raise ScopeConfigError(f"{key} must be a JSON array of integer ports")
            ports: list[int] = []
            for item in raw_val:
                if isinstance(item, bool) or not isinstance(item, int):
                    raise ScopeConfigError(f"Invalid integer port in {key}: {item!r}")
                ports.append(item)
            return tuple(ports)

        rl_raw = data.get("rate_limit") or {}
        if not isinstance(rl_raw, dict):
            raise ScopeConfigError("rate_limit must be an object")
        try:
            rl = RateLimit(
                requests_per_second=float(rl_raw.get("requests_per_second", 2.0)),
                burst=int(rl_raw.get("burst", 2)),
            )
        except (TypeError, ValueError) as exc:
            raise ScopeConfigError(f"Invalid rate_limit values: {exc}") from exc

        tw = data.get("testing_window") or {}
        if not isinstance(tw, dict):
            raise ScopeConfigError("testing_window must be an object")
        w_start = _parse_iso_utc(tw["start_utc"], "testing_window.start_utc") if tw.get("start_utc") else None
        w_end = _parse_iso_utc(tw["end_utc"], "testing_window.end_utc") if tw.get("end_utc") else None

        timeouts = data.get("timeouts") or {}
        if not isinstance(timeouts, dict):
            raise ScopeConfigError("timeouts must be an object")
        try:
            connect_s = float(timeouts.get("connect_seconds", 5.0))
            request_s = float(timeouts.get("request_seconds", 10.0))
        except (TypeError, ValueError) as exc:
            raise ScopeConfigError(f"Invalid timeout values: {exc}") from exc

        raw_accounts = data.get("approved_test_accounts", ())
        if not isinstance(raw_accounts, (list, tuple)):
            raise ScopeConfigError("approved_test_accounts must be a JSON array")

        cfg = cls(
            approved_domains=_as_str_tuple("approved_domains"),
            approved_ips=_as_str_tuple("approved_ips"),
            approved_cidrs=_as_str_tuple("approved_cidrs"),
            approved_ports=_as_port_tuple("approved_ports"),
            approved_protocols=tuple(x.lower() for x in _as_str_tuple("approved_protocols", ("https",))),
            permitted_categories=tuple(x.lower() for x in _as_str_tuple("permitted_categories", ("passive",))),
            excluded_domains=_as_str_tuple("excluded_domains"),
            excluded_ips=_as_str_tuple("excluded_ips"),
            excluded_paths=_as_str_tuple("excluded_paths"),
            rate_limit=rl,
            connect_timeout_seconds=connect_s,
            request_timeout_seconds=request_s,
            window_start_utc=w_start,
            window_end_utc=w_end,
            approved_test_accounts=tuple(
                {str(k): str(v) for k, v in item.items()}
                for item in raw_accounts
                if isinstance(item, dict)
            ),
            notes=str(data.get("notes", "")),
        )
        cfg.validate()
        return cfg

    @classmethod
    def from_file(cls, path: str | Path) -> "ScopeConfig":
        file_path = Path(path)
        if not file_path.is_file():
            raise ScopeConfigError(f"Scope file not found: {file_path}")
        try:
            raw = json.loads(file_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ScopeConfigError(f"Failed to parse scope JSON {file_path}: {exc}") from exc
        return cls.from_dict(raw)

    def check_window(self, now_utc: datetime | None = None) -> None:
        now = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
        if self.window_start_utc and now < self.window_start_utc:
            raise ScopeViolation(
                f"Current UTC time {now.isoformat()} is before testing window start {self.window_start_utc.isoformat()}"
            )
        if self.window_end_utc and now > self.window_end_utc:
            raise ScopeViolation(
                f"Current UTC time {now.isoformat()} is after testing window end {self.window_end_utc.isoformat()}"
            )

    def check_host(self, host: str) -> None:
        norm = _normalize_host(host)
        if not norm:
            raise ScopeViolation("Empty host is not permitted")

        ip_obj = _is_ip(norm)
        if ip_obj is not None:
            for ex_ip in self.excluded_ips:
                if ip_obj == _is_ip(ex_ip):
                    raise ScopeViolation(f"IP is explicitly excluded: {norm}")
            approved = any(ip_obj == _is_ip(a) for a in self.approved_ips)
            if not approved:
                for cidr in self.approved_cidrs:
                    net = _parse_network(cidr)
                    if net is not None and ip_obj in net:
                        approved = True
                        break
            if not approved:
                raise ScopeViolation(f"IP is not in approved_ips or approved_cidrs: {norm}")
            return

        for ex_dom in self.excluded_domains:
            if _host_matches_pattern(norm, ex_dom):
                raise ScopeViolation(f"Domain is explicitly excluded ({ex_dom}): {norm}")
        if not any(_host_matches_pattern(norm, pat) for pat in self.approved_domains):
            raise ScopeViolation(f"Domain is not in approved_domains: {norm}")

    def check_category(self, category: str) -> None:
        cat = category.strip().lower()
        if cat not in self.permitted_categories and "*" not in self.permitted_categories:
            raise ScopeViolation(
                f"Testing category {cat!r} is not in permitted_categories {list(self.permitted_categories)}"
            )

    def check_url(
        self,
        url: str,
        *,
        category: str | None = None,
        require_authorized: bool = False,
        authorized: bool = False,
        now_utc: datetime | None = None,
    ) -> None:
        if require_authorized and not authorized:
            raise ScopeViolation(
                "Active network request refused: pass --confirm-authorized with an approved scope file."
            )
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        if not scheme or not parsed.hostname:
            raise ScopeViolation(f"Invalid URL (missing scheme or host): {url!r}")
        if scheme not in self.approved_protocols:
            raise ScopeViolation(
                f"Protocol {scheme!r} not in approved_protocols {list(self.approved_protocols)}"
            )
        port = parsed.port
        if port is None:
            port = 443 if scheme == "https" else 80 if scheme == "http" else -1
        if port not in self.approved_ports:
            raise ScopeViolation(f"Port {port} not in approved_ports {list(self.approved_ports)}")
        self.check_host(parsed.hostname)
        path = parsed.path or "/"
        for ex_path in self.excluded_paths:
            if path.startswith(ex_path):
                raise ScopeViolation(f"Path {path!r} matches excluded prefix {ex_path!r}")
        if category is not None:
            self.check_category(category)
        self.check_window(now_utc=now_utc)

    def check_endpoint(
        self,
        host: str,
        port: int,
        protocol: str = "tls",
        *,
        category: str | None = None,
        require_authorized: bool = False,
        authorized: bool = False,
        now_utc: datetime | None = None,
    ) -> None:
        if require_authorized and not authorized:
            raise ScopeViolation(
                "Active network connection refused: pass --confirm-authorized with an approved scope file."
            )
        proto = protocol.lower()
        if proto not in self.approved_protocols:
            raise ScopeViolation(f"Protocol {proto!r} not in approved_protocols {list(self.approved_protocols)}")
        if port not in self.approved_ports:
            raise ScopeViolation(f"Port {port} not in approved_ports {list(self.approved_ports)}")
        self.check_host(host)
        if category is not None:
            self.check_category(category)
        self.check_window(now_utc=now_utc)

    def is_url_in_scope(self, url: str) -> tuple[bool, str]:
        try:
            self.check_url(url)
            return True, "in_scope"
        except ScopeViolation as exc:
            return False, str(exc)

    def is_host_in_scope(self, host: str) -> tuple[bool, str]:
        try:
            self.check_host(host)
            return True, "in_scope"
        except ScopeViolation as exc:
            return False, str(exc)
