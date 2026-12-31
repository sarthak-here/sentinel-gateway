"""CORS (Fetch standard): preflight answers and response headers."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from sentinel.routing import CorsPolicy

Headers = list[tuple[bytes, bytes]]


def _one(headers: Iterable[tuple[bytes, bytes]], name: bytes) -> bytes | None:
    values = [v for n, v in headers if n == name]
    return values[0] if len(values) == 1 else None


def is_preflight(method: bytes, headers: Iterable[tuple[bytes, bytes]]) -> bool:
    headers = list(headers)
    return (
        method == b"OPTIONS"
        and _one(headers, b"origin") is not None
        and _one(headers, b"access-control-request-method") is not None
    )


@dataclass(frozen=True, slots=True)
class CorsDecision:
    allowed: bool
    headers: Headers  # to add to the response (empty when not allowed)


def _origin_allowed(policy: CorsPolicy, origin: str) -> bool:
    return "*" in policy.allow_origins or origin in policy.allow_origins


def _base_headers(policy: CorsPolicy, origin: str) -> Headers:
    if "*" in policy.allow_origins and not policy.allow_credentials:
        return [(b"access-control-allow-origin", b"*")]
    # Echo the one allowed origin. Vary tells caches that the response differs
    # by Origin, or a CDN could serve origin A's answer to origin B.
    out = [(b"access-control-allow-origin", origin.encode()), (b"vary", b"Origin")]
    if policy.allow_credentials:
        out.append((b"access-control-allow-credentials", b"true"))
    return out


def actual_request(policy: CorsPolicy, headers: Iterable[tuple[bytes, bytes]]) -> Headers:
    """CORS headers for a normal (non-preflight) response; [] if not a CORS request
    or the origin is not allowed (then the browser hides the response)."""
    origin = _one(headers, b"origin")
    if origin is None:
        return []
    text = origin.decode("latin-1")
    if not _origin_allowed(policy, text):
        return [(b"vary", b"Origin")] if "*" not in policy.allow_origins else []
    out = _base_headers(policy, text)
    if policy.expose_headers:
        out.append((b"access-control-expose-headers", ", ".join(policy.expose_headers).encode()))
    return out


def preflight(policy: CorsPolicy, headers: Iterable[tuple[bytes, bytes]]) -> CorsDecision:
    headers = list(headers)
    origin = (_one(headers, b"origin") or b"").decode("latin-1")
    method = (_one(headers, b"access-control-request-method") or b"").decode("latin-1")
    raw_requested = b",".join(v for n, v in headers if n == b"access-control-request-headers")
    requested = [h.strip().lower() for h in raw_requested.decode("latin-1").split(",") if h.strip()]

    any_header = "*" in policy.allow_headers and not policy.allow_credentials
    ok = (
        _origin_allowed(policy, origin)
        and method in policy.allow_methods
        and (any_header or all(h in policy.allow_headers for h in requested))
    )
    if not ok:
        return CorsDecision(False, [(b"vary", b"Origin")])
    out = _base_headers(policy, origin)
    out.append((b"access-control-allow-methods", ", ".join(policy.allow_methods).encode()))
    if requested:
        # Echo exactly what was asked for (it all passed the check above).
        out.append((b"access-control-allow-headers", ", ".join(requested).encode()))
    out.append((b"access-control-max-age", str(policy.max_age).encode()))
    return CorsDecision(True, out)


def replace_cors_headers(headers: Headers, cors: Headers) -> Headers:
    """The gateway owns CORS for the route: drop whatever the upstream said."""
    return [(n, v) for n, v in headers if not n.startswith(b"access-control-")] + cors
