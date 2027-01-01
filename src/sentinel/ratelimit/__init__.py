"""Rate limiting: per-route policies, a local and a Redis-backed implementation."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import math
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass

import redis.asyncio as aioredis
from redis.exceptions import RedisError

from sentinel.ratelimit.lua import TOKEN_BUCKET
from sentinel.routing import RateLimitPolicy

log = logging.getLogger(__name__)

Headers = list[tuple[bytes, bytes]]


@dataclass(frozen=True, slots=True)
class RedisSettings:
    url: str = "redis://127.0.0.1:6379/0"
    timeout: float = 0.05  # a limiter that adds latency is worse than none: fail fast
    prefix: str = "sentinel:rl"
    max_connections: int = 32  # per gateway process; checks queue for a free one


@dataclass(frozen=True, slots=True)
class Decision:
    allowed: bool
    limit: int
    remaining: int
    retry_after: float  # seconds; 0 when allowed

    def headers(self) -> Headers:
        out = [
            (b"x-ratelimit-limit", str(self.limit).encode()),
            (b"x-ratelimit-remaining", str(max(0, self.remaining)).encode()),
        ]
        if not self.allowed:  # whole seconds, rounded up (RFC 9110 Retry-After)
            out.append((b"retry-after", str(max(1, math.ceil(self.retry_after))).encode()))
        return out


class LimiterUnavailableError(Exception):
    """The shared store failed and the policy says fail closed."""


def limiter_key(prefix: str, route_label: str, algorithm: str, value: bytes) -> str:
    # Hash the client-supplied value: bounded key size, no key injection via
    # crafted header values, and no raw IPs or tenant ids sitting in Redis.
    digest = hashlib.blake2b(value, digest_size=12).hexdigest()
    return f"{prefix}:{algorithm}:{route_label}:{digest}"


class LocalLimiter:
    """Same algorithms in process memory: for a single node, or tests.

    Bounded: the least recently used keys are dropped beyond ``max_keys``, so a
    flood of distinct keys (spoofed headers) cannot exhaust memory. Dropping a
    key resets it to "full", which only ever errs towards allowing.
    """

    def __init__(self, max_keys: int = 100_000, clock: Callable[[], float] = time.monotonic):
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._max_keys = max_keys
        self._clock = clock

    def hit(self, key: str, policy: RateLimitPolicy) -> Decision:
        now = self._clock()
        rate = policy.limit / policy.window  # tokens per second
        capacity = policy.capacity
        tokens, ts = self._buckets.pop(key, (float(capacity), now))
        tokens = min(capacity, tokens + max(0.0, now - ts) * rate)
        allowed = tokens >= 1
        tokens = tokens - 1 if allowed else tokens
        self._buckets[key] = (tokens, now)
        if len(self._buckets) > self._max_keys:
            self._buckets.popitem(last=False)
        retry = 0.0 if allowed else (1 - tokens) / rate
        return Decision(allowed, capacity, int(tokens), retry)


class RedisLimiter:
    def __init__(self, settings: RedisSettings, client: aioredis.Redis | None = None) -> None:
        self.settings = settings
        # A *blocking* pool: with redis-py's default pool, request number 101 of a
        # burst raises "Too many connections" at once. The limiter would treat that
        # as an outage and fail open, switching itself off exactly under load.
        # Here checks wait for a free connection, up to the limiter timeout.
        self._client = client or aioredis.Redis(
            connection_pool=aioredis.BlockingConnectionPool.from_url(
                settings.url,
                max_connections=settings.max_connections,
                timeout=settings.timeout,
                socket_connect_timeout=settings.timeout,
                socket_timeout=settings.timeout,
            )
        )
        # register_script sends EVALSHA (script body cached in Redis) and falls
        # back to EVAL when Redis answers NOSCRIPT (e.g. after a Redis restart).
        self._token_bucket = self._client.register_script(TOKEN_BUCKET)

    async def hit(self, key: str, policy: RateLimitPolicy) -> Decision:
        rate_per_ms = policy.limit / (policy.window * 1000)
        async with asyncio.timeout(self.settings.timeout):
            allowed, remaining, retry_ms = await self._token_bucket(
                keys=[key], args=[rate_per_ms, policy.capacity, 1]
            )
        return Decision(bool(allowed), policy.capacity, int(remaining), int(retry_ms) / 1000)

    async def aclose(self) -> None:
        await self._client.aclose()


class RateLimiter:
    """Routes each check to the policy's backend and applies its failure mode."""

    def __init__(self, redis: RedisSettings | None = None) -> None:
        self.local = LocalLimiter()
        self._redis_settings = redis
        self._redis: RedisLimiter | None = None

    def configure(self, redis: RedisSettings | None) -> list[RedisLimiter]:
        """Apply new Redis settings (on reload). Returns clients to close."""
        if redis == self._redis_settings:
            return []
        old = [self._redis] if self._redis is not None else []
        self._redis_settings = redis
        self._redis = None
        return old

    def _redis_limiter(self) -> RedisLimiter:
        if self._redis is None:
            assert self._redis_settings is not None, "config validation requires redis:"
            self._redis = RedisLimiter(self._redis_settings)
        return self._redis

    async def check(
        self, policy: RateLimitPolicy, route_label: str, value: bytes
    ) -> Decision | None:
        """The decision, or None when Redis failed and the policy fails open."""
        prefix = self._redis_settings.prefix if self._redis_settings else "sentinel:rl"
        key = limiter_key(prefix, route_label, policy.algorithm, value)
        if policy.backend == "local":
            return self.local.hit(key, policy)
        try:
            return await self._redis_limiter().hit(key, policy)
        except (RedisError, OSError, TimeoutError) as exc:
            if policy.on_error == "deny":
                raise LimiterUnavailableError(str(exc)) from None
            # Fail open: a limiter outage should not become an API outage.
            log.warning("rate limiter unavailable, allowing request: %r", exc)
            return None

    async def aclose(self) -> None:
        if self._redis is not None:
            await self._redis.aclose()
            self._redis = None
