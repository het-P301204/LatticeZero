"""HTTP hardening: request size limits, rate limiting, security headers, client identification."""

from __future__ import annotations

import ipaddress
import threading
import time
from collections import OrderedDict, deque

from fastapi import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .config import get_settings
from .errors import ApiError, error_body


def client_ip(scope_or_request) -> str:
    """Client IP for rate limiting.

    The direct peer is used unless it is a trusted proxy. Behind trusted proxies the
    X-Forwarded-For chain is read from the right, skipping trusted hops, because only the
    entries appended by our own proxies are trustworthy; anything further left was supplied
    by the client.
    """
    scope = scope_or_request.scope if isinstance(scope_or_request, Request) else scope_or_request
    peer = (scope.get("client") or ("unknown", 0))[0]
    if not _trusted_proxy(peer):
        return peer
    chain: list[str] = []
    for name, value in scope.get("headers", []):
        if name == b"x-forwarded-for":
            chain.extend(part.strip() for part in value.decode("latin-1").split(","))
    for hop in reversed(chain):
        try:
            ipaddress.ip_address(hop)
        except ValueError:
            break  # malformed: stop and fall back to the peer
        if not _trusted_proxy(hop):
            return hop
    return peer


def _trusted_proxy(peer: str) -> bool:
    """The Next.js rewrite proxy (loopback locally, the web container's network in Compose)."""
    try:
        ip = ipaddress.ip_address(peer)
    except ValueError:
        return False
    return any(ip in ipaddress.ip_network(c, strict=False) for c in get_settings().trusted_proxy_cidrs)


def limit_key(ip: str) -> str:
    """Rate-limit bucket for an address: one per IPv4 address, one per IPv6 /64.

    Anything that is not an address shares one bucket, so free-form values cannot be rotated
    to get fresh limits (e.g. if a server in front rewrote the client from a forged header).
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "not-an-address"
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return str(addr)


class RateLimiter:
    """Sliding-window limiter keyed by client and bucket name (in-memory, single process).

    Keys are kept in least-recently-used order, so idle clients are dropped from the front
    in O(1) per request and the table never exceeds ``max_keys``.
    """

    def __init__(self, max_keys: int = 50_000) -> None:
        self._hits: OrderedDict[tuple[str, str], deque[float]] = OrderedDict()
        self._lock = threading.Lock()
        self._max_keys = max_keys
        self._max_window = 0.0

    def __len__(self) -> int:
        return len(self._hits)

    def clear(self) -> None:
        with self._lock:
            self._hits.clear()

    def check(self, key: str, bucket: str, limit: int, window_s: float = 60.0) -> None:
        now = time.monotonic()
        k = (bucket, key)
        with self._lock:
            self._max_window = max(self._max_window, window_s)
            q = self._hits.get(k)
            if q is None:
                q = self._hits[k] = deque()
            else:
                self._hits.move_to_end(k)
            while q and now - q[0] > window_s:
                q.popleft()
            if len(q) >= limit:
                retry = max(1, int(window_s - (now - q[0])) + 1)
                raise ApiError(429, "rate_limited", f"Too many requests. Try again in {retry} s.",
                               headers={"Retry-After": str(retry)})
            q.append(now)
            self._evict(now, k)

    def _evict(self, now: float, current: tuple[str, str]) -> None:
        while self._hits:
            oldest_key, oldest = next(iter(self._hits.items()))
            if oldest_key == current:
                return
            idle = not oldest or now - oldest[-1] > self._max_window
            if not idle and len(self._hits) <= self._max_keys:
                return
            self._hits.popitem(last=False)


limiter = RateLimiter()


def rate_limit(bucket: str, per_minute: int):
    """FastAPI dependency factory: ``Depends(rate_limit("scan", 6))``."""

    def _dep(request: Request) -> None:
        limiter.check(limit_key(client_ip(request)), bucket, per_minute)

    return _dep


_SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
]
_API_CSP = b"default-src 'none'; frame-ancestors 'none'"
_DOCS_CSP = (b"default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
             b"style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: "
             b"https://fastapi.tiangolo.com; frame-ancestors 'none'")


_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
# Browsers send Sec-Fetch-Site on every request. "same-site" still includes other ports and
# subdomains of the same site, so only same-origin (or user-initiated "none") may write.
_CROSS_SITE = {"cross-site", "same-site"}


def _header(scope: Scope, name: bytes) -> str | None:
    for k, v in scope.get("headers", []):
        if k == name:
            return v.decode("latin-1").strip().lower()
    return None


def _hostname(value: str) -> str:
    """Host header value without its port: 'localhost:3000' -> 'localhost', '[::1]:8000' -> '::1'."""
    if value.startswith("["):
        return value[1:value.find("]")] if "]" in value else value
    return value.rsplit(":", 1)[0] if value.count(":") == 1 else value


def _host_allowed(scope: Scope) -> bool:
    """Reject unknown Host names so a DNS-rebinding page cannot talk to a local deployment.

    Behind the Next.js proxy the Host is rewritten to the API origin, so the browser's original
    Host arrives in X-Forwarded-Host. Whenever that header is present it must be allowed too,
    whoever the peer appears to be: the peer address itself can be rewritten by a server that
    honours forwarding headers.
    """
    allowed = get_settings().allowed_hosts
    if "*" in allowed:
        return True
    host = _header(scope, b"host")
    if host is None or _hostname(host) not in allowed:
        return False
    forwarded = _header(scope, b"x-forwarded-host")
    return forwarded is None or all(
        _hostname(h.strip()) in allowed for h in forwarded.split(",")
    )


class HardeningMiddleware:
    """Pure ASGI middleware: body size limit, global per-client rate limit, security headers."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        s = get_settings()
        path: str = scope.get("path", "")

        async def send_json(status: int, body: dict, extra: list | None = None) -> None:
            import json

            payload = json.dumps(body).encode()
            headers = [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(payload)).encode()),
            ]
            await send({"type": "http.response.start", "status": status, "headers": headers + (extra or [])})
            await send({"type": "http.response.body", "body": payload})

        if not _host_allowed(scope):
            await send_json(400, error_body("invalid_host", "Unrecognised Host header"))
            return
        if scope.get("method") not in _SAFE_METHODS and _header(scope, b"sec-fetch-site") in _CROSS_SITE:
            await send_json(403, error_body("cross_site_request", "Cross-site requests cannot change data"))
            return

        if path.startswith("/api/v1/") and path != "/api/v1/health":
            try:
                limiter.check(limit_key(client_ip(scope)), "api", s.rate_limit_per_minute)
            except ApiError as exc:
                await send_json(429, error_body(exc.code, exc.message),
                                [(b"retry-after", exc.headers["Retry-After"].encode())])
                return

        limit = s.max_request_bytes
        for name, value in scope.get("headers", []):
            if name == b"content-length":
                try:
                    if int(value) > limit:
                        await send_json(413, error_body("payload_too_large",
                                                        f"Request body exceeds {limit // (1024 * 1024)} MiB"))
                        return
                except ValueError:
                    await send_json(400, error_body("bad_request", "Invalid Content-Length"))
                    return

        received = 0

        async def limited_receive() -> Message:
            nonlocal received
            msg = await receive()
            if msg["type"] == "http.request":
                received += len(msg.get("body", b""))
                if received > limit:
                    raise ApiError(413, "payload_too_large", "Request body too large")
            return msg

        is_docs = path.startswith("/api/docs") or path.startswith("/api/redoc")

        async def send_with_headers(msg: Message) -> None:
            if msg["type"] == "http.response.start":
                headers = list(msg.get("headers", []))
                existing = {h[0].lower() for h in headers}
                for k, v in _SECURITY_HEADERS:
                    if k not in existing:
                        headers.append((k, v))
                if b"content-security-policy" not in existing:
                    headers.append((b"content-security-policy", _DOCS_CSP if is_docs else _API_CSP))
                if b"cache-control" not in existing:
                    headers.append((b"cache-control", b"no-store"))
                msg["headers"] = headers
            await send(msg)

        await self.app(scope, limited_receive, send_with_headers)


def require_local_mode(feature: str) -> None:
    if get_settings().is_public:
        raise ApiError(403, "disabled_in_public_mode", f"{feature} is disabled in public mode")
