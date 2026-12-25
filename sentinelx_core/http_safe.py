"""Safe, read-only, scope-enforced stdlib HTTP client for authorized checks."""

from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Mapping
from urllib.parse import urljoin

from .scope import ScopeConfig, ScopeViolation, TokenBucketLimiter

ALLOWED_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
DEFAULT_MAX_BYTES = 1_048_576  # 1 MiB


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable automatic redirects so scope checks cannot be bypassed."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


@dataclass(frozen=True)
class SafeHttpResponse:
    url: str
    status: int
    headers: list[tuple[str, str]]
    body: bytes
    truncated: bool

    def header_values(self, name: str) -> list[str]:
        target = name.lower()
        return [v for k, v in self.headers if k.lower() == target]

    def header_first(self, name: str) -> str | None:
        vals = self.header_values(name)
        return vals[0] if vals else None


def safe_fetch(
    url: str,
    *,
    scope: ScopeConfig,
    category: str,
    authorized: bool,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    timeout: float | None = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_redirects: int = 0,
    limiter: TokenBucketLimiter | None = None,
    user_agent: str = "SENTINEL-X-Defensive-Auditor/0.1",
) -> SafeHttpResponse:
    """Perform a single bounded, scope-validated read-only HTTP request."""
    verb = method.upper()
    if verb not in ALLOWED_SAFE_METHODS:
        raise ScopeViolation(f"HTTP method {verb!r} blocked; only {sorted(ALLOWED_SAFE_METHODS)} are allowed.")

    effective_timeout = timeout if timeout is not None else scope.request_timeout_seconds
    if effective_timeout <= 0:
        raise ValueError("timeout must be > 0")
    if max_bytes <= 0:
        raise ValueError("max_bytes must be > 0")

    bucket = limiter or TokenBucketLimiter(scope.rate_limit)
    current_url = url
    redirects_remaining = max(0, max_redirects)

    opener = urllib.request.build_opener(
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    )

    while True:
        scope.check_url(
            current_url,
            category=category,
            require_authorized=True,
            authorized=authorized,
        )
        bucket.acquire()

        req_headers = {"User-Agent": user_agent}
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(current_url, headers=req_headers, method=verb)

        try:
            with opener.open(req, timeout=effective_timeout) as resp:
                raw_headers = list(resp.headers.items())
                data = resp.read(max_bytes + 1)
                truncated = len(data) > max_bytes
                return SafeHttpResponse(
                    url=current_url,
                    status=int(getattr(resp, "status", 200)),
                    headers=raw_headers,
                    body=data[:max_bytes],
                    truncated=truncated,
                )
        except urllib.error.HTTPError as exc:
            raw_headers = list(exc.headers.items()) if exc.headers else []
            if exc.code in {301, 302, 303, 307, 308} and redirects_remaining > 0:
                location = exc.headers.get("Location") if exc.headers else None
                if location:
                    current_url = urljoin(current_url, location)
                    redirects_remaining -= 1
                    continue
            body = exc.read(max_bytes + 1) if hasattr(exc, "read") else b""
            truncated = len(body) > max_bytes
            return SafeHttpResponse(
                url=current_url,
                status=int(exc.code),
                headers=raw_headers,
                body=body[:max_bytes],
                truncated=truncated,
            )
