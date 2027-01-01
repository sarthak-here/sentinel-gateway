"""Routing table: pick a route (and so an upstream) from the request's Host and path."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

from sentinel.access import AccessRules


@dataclass(frozen=True, slots=True)
class Target:
    """One upstream server address."""

    host: str
    port: int

    @property
    def authority(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"

    def __str__(self) -> str:
        return self.authority


@dataclass(frozen=True, slots=True)
class PoolSettings:
    max_connections: int = 100  # in-use connections per target
    max_idle: int = 16  # idle keep-alive connections kept per target
    idle_timeout: float = 30.0  # drop idle connections older than this
    acquire_timeout: float = 5.0  # wait for a free slot before answering 503


@dataclass(frozen=True, slots=True)
class HealthSettings:
    path: str = "/healthz"
    interval: float = 5.0  # seconds between probes
    timeout: float = 1.0  # per probe
    healthy_threshold: int = 2  # consecutive passes to re-admit
    unhealthy_threshold: int = 3  # consecutive failures to eject


@dataclass(frozen=True, slots=True)
class BreakerSettings:
    failure_threshold: int = 5  # consecutive failures that open the circuit
    open_seconds: float = 10.0  # how long an open circuit rejects traffic
    half_open_requests: int = 1  # probes allowed through after the cool-down
    failure_statuses: tuple[int, ...] = (502, 503, 504)  # upstream answers that count as failures


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    """Retries apply only to requests that are safe to send twice: idempotent
    methods with no body (a streamed body cannot be replayed)."""

    attempts: int = 0  # retries after the first try (0 = off)
    on_status: tuple[int, ...] = (502, 503, 504)  # upstream statuses worth retrying
    per_try_timeout: float | None = None  # cap one try so a hung target leaves time to retry
    backoff_base: float = 0.025
    backoff_max: float = 0.25


@dataclass(frozen=True, slots=True)
class CorsPolicy:
    """Which browser origins may read responses from this route.

    CORS is not access control: it tells *browsers* whether a page from another
    origin may read the response. curl ignores it. Protect data with auth.
    """

    allow_origins: tuple[str, ...]  # "https://app.example.com", or "*" for any
    allow_methods: tuple[str, ...] = ("GET", "HEAD", "POST")
    allow_headers: tuple[str, ...] = ()  # lowercase; "*" = any (not with credentials)
    expose_headers: tuple[str, ...] = ()
    allow_credentials: bool = False  # cookies / Authorization from the browser
    max_age: int = 600  # seconds the browser may cache a preflight answer


@dataclass(frozen=True, slots=True)
class RateLimitPolicy:
    """``limit`` requests per ``window`` seconds for each key (client IP, header...).

    token_bucket: refills ``limit`` tokens per ``window`` and holds up to ``burst``,
    so short bursts are allowed while the long-run average stays at the limit.
    sliding_window: at most ``limit`` requests in any ``window`` (estimated from
    two fixed-window counters); no bursts beyond the limit. Suits quotas.
    """

    limit: int
    window: float = 1.0
    algorithm: str = "token_bucket"
    burst: int | None = None  # bucket size (token_bucket only); None = limit
    key: str = "client_ip"  # client_ip | subject (authenticated tenant) | header:<Name>
    backend: str = "local"  # local (this process) | redis (shared by all gateway nodes)
    on_error: str = "allow"  # redis down: allow (fail open) or deny (fail closed, 503)

    @property
    def capacity(self) -> int:
        return self.burst if self.burst is not None else self.limit


@dataclass(frozen=True, slots=True)
class Upstream:
    name: str
    targets: tuple[Target, ...]
    pool: PoolSettings = PoolSettings()
    balancer: str = "round_robin"  # round_robin | least_connections | consistent_hash
    hash_key: str = "client_ip"  # consistent_hash only: client_ip | path | header:<Name>
    health: HealthSettings | None = None  # None: no active checks, always eligible
    retry_budget: float = 0.2  # retries may add at most this fraction of extra load
    circuit_breaker: BreakerSettings | None = None  # None: no breaker
    # Bulkhead: cap on concurrent requests to this upstream across all targets.
    # Excess requests get 503 at once rather than queueing behind a slow upstream.
    max_concurrent_requests: int | None = None


@dataclass(frozen=True, slots=True)
class Route:
    upstream: str
    path_prefix: str = "/"
    host: str | None = None  # exact ("api.example.com") or wildcard ("*.example.com")
    strip_prefix: bool = False
    # Total budget from receiving the request to receiving the upstream's response
    # head (pool wait + connect + upload + upstream think time). None: gateway default.
    timeout: float | None = None
    retries: RetryPolicy = RetryPolicy()
    auth: str | None = None  # name of a provider under the top-level "auth:" key
    cors: CorsPolicy | None = None
    rate_limit: RateLimitPolicy | None = None
    name: str | None = None  # stable id (rate-limit keys, later metrics); default: host + path
    access: AccessRules | None = None  # IP allow/deny for this route (after the global rules)

    @property
    def label(self) -> str:
        """Stable identifier, e.g. for rate-limit keys: ``api.example.com/users``."""
        return self.name or f"{self.host or '*'}{self.path_prefix}"

    @property
    def _prefix(self) -> str:
        return self.path_prefix.rstrip("/")

    def host_matches(self, host: str | None) -> bool:
        if self.host is None:
            return True
        if host is None:
            return False
        if self.host.startswith("*."):
            return host.endswith(self.host[1:]) and len(host) > len(self.host) - 1
        return host == self.host

    def path_matches(self, path: str) -> bool:
        """Prefix match on segment boundaries: /users matches /users and /users/1, not /usersx."""
        prefix = self._prefix
        return not prefix or path == prefix or path.startswith(prefix + "/")

    def rewrite(self, target: bytes) -> bytes:
        """Apply strip_prefix to a request target (path plus optional query)."""
        if not self.strip_prefix or not self._prefix:
            return target
        path, sep, query = target.partition(b"?")
        rest = path[len(self._prefix.encode()) :] or b"/"
        return rest + sep + query

    @property
    def specificity(self) -> tuple[int, int, int]:
        """Sort key: exact host > wildcard host (longer suffix first) > any host, then
        longest path prefix. Host is chosen first, like nginx server blocks."""
        if self.host is None:
            host_rank, host_len = 0, 0
        elif self.host.startswith("*."):
            host_rank, host_len = 1, len(self.host)
        else:
            host_rank, host_len = 2, len(self.host)
        return host_rank, host_len, len(self._prefix)


class Router:
    def __init__(self, routes: Iterable[Route]) -> None:
        indexed = list(enumerate(routes))
        # Most specific first; declaration order breaks ties.
        indexed.sort(key=lambda item: (tuple(-x for x in item[1].specificity), item[0]))
        self._routes = tuple(route for _, route in indexed)

    @property
    def routes(self) -> tuple[Route, ...]:
        return self._routes

    def match(self, host: str | None, path: str) -> Route | None:
        for route in self._routes:
            if route.host_matches(host) and route.path_matches(path):
                return route
        return None


class BadTargetError(ValueError):
    pass


# "." or ".." as a whole path segment, raw or percent-encoded (%2e / %2E).
_DOT_SEGMENT = re.compile(r"(^|/)(\.|%2e){1,2}(/|$)", re.IGNORECASE)


def request_path(target: bytes) -> str:
    """Extract the path used for routing from a request target.

    Requests with dot-segments are rejected: matching "/public/../admin" against
    the "/public" route and letting the upstream normalise it to "/admin" would
    bypass any route-level protection on /admin.
    """
    text = target.decode("ascii", errors="strict") if target.isascii() else ""
    if not text:
        raise BadTargetError("request target must be non-empty ASCII")
    if text.startswith(("http://", "https://")):  # absolute-form
        text = urlsplit(text).path or "/"
    path = text.split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/"):
        raise BadTargetError(f"unsupported request target {text!r}")
    if _DOT_SEGMENT.search(path):
        raise BadTargetError("dot-segments are not allowed in the path")
    return path


def normalize_host(raw: bytes | None) -> str | None:
    """Lower-case the Host header value and drop the port (and IPv6 brackets)."""
    if not raw:
        return None
    host = raw.decode("latin-1").strip().lower()
    if host.startswith("["):
        host = host[1 : host.find("]")] if "]" in host else host
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    return host.rstrip(".") or None
