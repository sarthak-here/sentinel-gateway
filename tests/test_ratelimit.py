"""Token bucket rate limiting: algorithm, Redis atomicity, and the gateway's 429s."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
import pytest
import redis.asyncio as aioredis

from sentinel.config import Settings
from sentinel.gateway_config import ConfigError, ConfigHolder, parse_config
from sentinel.http.proxy import HttpProxy
from sentinel.ratelimit import (
    LocalLimiter,
    RateLimiter,
    RedisLimiter,
    RedisSettings,
    limiter_key,
)
from sentinel.routing import RateLimitPolicy
from sentinel.server import Server
from tests.fakes import FakeUpstream
from tests.redis_tools import redis_settings

__all__ = ["redis_settings"]  # pytest fixture, imported for use below


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


# ---------------------------------------------------------------- algorithm


def test_bucket_allows_a_burst_then_refills_at_the_rate() -> None:
    clock = Clock()
    limiter = LocalLimiter(clock=clock)
    policy = RateLimitPolicy(limit=10, window=1.0, burst=5)  # 10/s, bursts of 5
    results = [limiter.hit("k", policy).allowed for _ in range(7)]
    assert results == [True] * 5 + [False] * 2
    denied = limiter.hit("k", policy)
    assert denied.retry_after == pytest.approx(0.1)  # one token every 100 ms
    clock.now = 0.1
    assert limiter.hit("k", policy).allowed
    assert not limiter.hit("k", policy).allowed
    clock.now = 10.0  # long idle: refills to the burst size, not beyond
    assert sum(limiter.hit("k", policy).allowed for _ in range(10)) == 5


def test_keys_are_independent() -> None:
    limiter = LocalLimiter(clock=Clock())
    policy = RateLimitPolicy(limit=1, window=60)
    assert limiter.hit("a", policy).allowed
    assert not limiter.hit("a", policy).allowed
    assert limiter.hit("b", policy).allowed


def test_local_limiter_memory_is_bounded() -> None:
    limiter = LocalLimiter(max_keys=100, clock=Clock())
    policy = RateLimitPolicy(limit=1, window=60)
    for i in range(1000):  # e.g. an attacker rotating spoofed header values
        limiter.hit(f"k{i}", policy)
    assert len(limiter._buckets) == 100


def test_key_hashes_client_values() -> None:
    key = limiter_key("p", "*/api", "token_bucket", b"tenant\r\nFLUSHALL" * 100)
    assert len(key) < 100
    assert "FLUSHALL" not in key


# -------------------------------------------------------------------- Redis


async def test_redis_bucket_matches_the_algorithm(redis_settings: RedisSettings) -> None:
    limiter = RedisLimiter(redis_settings)
    policy = RateLimitPolicy(limit=5, window=60, backend="redis")
    key = f"{redis_settings.prefix}:basic"
    decisions = [await limiter.hit(key, policy) for _ in range(6)]
    assert [d.allowed for d in decisions] == [True] * 5 + [False]
    assert [d.remaining for d in decisions[:5]] == [4, 3, 2, 1, 0]
    assert decisions[-1].retry_after == pytest.approx(12, abs=0.1)  # 60 s / 5 tokens
    await limiter.aclose()


async def test_redis_bucket_refills_and_expires(redis_settings: RedisSettings) -> None:
    limiter = RedisLimiter(redis_settings)
    policy = RateLimitPolicy(limit=20, window=1.0, burst=2, backend="redis")  # 1 token / 50 ms
    key = f"{redis_settings.prefix}:refill"
    assert (await limiter.hit(key, policy)).allowed
    assert (await limiter.hit(key, policy)).allowed
    assert not (await limiter.hit(key, policy)).allowed
    await asyncio.sleep(0.12)
    assert (await limiter.hit(key, policy)).allowed
    client = aioredis.Redis.from_url(redis_settings.url)
    ttl = await client.pttl(key)
    assert 0 < ttl <= 1200  # gone once it would be full again (+1 s slack)
    await client.aclose()
    await limiter.aclose()


async def test_many_nodes_never_overspend(redis_settings: RedisSettings) -> None:
    """Four "gateway nodes" (separate clients and connection pools) hit one key
    with 400 concurrent requests. Exactly the bucket size may pass."""
    nodes = [RedisLimiter(redis_settings) for _ in range(4)]
    policy = RateLimitPolicy(limit=50, window=3600, backend="redis")
    key = f"{redis_settings.prefix}:race"
    results = await asyncio.gather(*(nodes[i % 4].hit(key, policy) for i in range(400)))
    assert sum(d.allowed for d in results) == 50
    for node in nodes:
        await node.aclose()


async def test_burst_larger_than_the_pool_does_not_fail_open(
    redis_settings: RedisSettings,
) -> None:
    """300 concurrent checks on one node, 32 Redis connections. With a pool that
    raises when exhausted, the overflow would fail open and all 300 would pass."""
    limiter = RateLimiter(redis_settings)
    policy = RateLimitPolicy(limit=20, window=3600, backend="redis")
    decisions = await asyncio.gather(
        *(limiter.check(policy, "*/api", b"one-client") for _ in range(300))
    )
    assert None not in decisions  # no check fell back to fail-open
    assert sum(d is not None and d.allowed for d in decisions) == 20
    await limiter.aclose()


async def test_naive_read_modify_write_overspends(redis_settings: RedisSettings) -> None:
    """Why the Lua script: the same bucket done as read, compute, write from the
    gateway lets concurrent requests read the same token count and all pass."""
    client = aioredis.Redis(
        connection_pool=aioredis.BlockingConnectionPool.from_url(redis_settings.url)
    )
    key = f"{redis_settings.prefix}:naive"
    await client.set(key, 50)

    async def naive_hit() -> bool:
        tokens = int(await client.get(key) or 0)
        if tokens < 1:
            return False
        await client.set(key, tokens - 1)
        return True

    allowed = sum(await asyncio.gather(*(naive_hit() for _ in range(400))))
    assert allowed > 50  # overspent; the Lua version above is exactly 50
    await client.aclose()


# ------------------------------------------------------------ through the gateway


def config(port: int, rate_limit: dict[str, Any], **top: Any) -> dict[str, Any]:
    return {
        "upstreams": {"app": {"targets": [f"127.0.0.1:{port}"]}},
        "routes": [
            {"path_prefix": "/api", "upstream": "app", "rate_limit": rate_limit},
            {"path_prefix": "/", "upstream": "app"},
        ],
        **top,
    }


@asynccontextmanager
async def gateway(rate_limit: dict[str, Any], **top: Any) -> AsyncIterator[httpx.AsyncClient]:
    async with FakeUpstream() as app:
        holder = ConfigHolder(parse_config(config(app.port, rate_limit, **top)))
        proxy = Server(HttpProxy(Settings(), holder))
        await proxy.start()
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as client:
            yield client
        await proxy.shutdown()


async def test_gateway_answers_429_with_retry_after() -> None:
    async with gateway({"limit": 3, "window": 60}) as client:
        ok = [await client.get("/api/x") for _ in range(3)]
        assert [r.status_code for r in ok] == [200, 200, 200]
        assert [r.headers["x-ratelimit-remaining"] for r in ok] == ["2", "1", "0"]
        assert ok[0].headers["x-ratelimit-limit"] == "3"
        limited = await client.get("/api/x")
        assert limited.status_code == 429
        assert limited.headers["retry-after"] == "20"
        assert (await client.get("/other")).status_code == 200  # route without a limit


async def test_header_key_gives_each_tenant_a_bucket() -> None:
    async with gateway({"limit": 1, "window": 60, "key": "header:X-Tenant"}) as client:
        assert (await client.get("/api", headers={"X-Tenant": "a"})).status_code == 200
        assert (await client.get("/api", headers={"X-Tenant": "a"})).status_code == 429
        assert (await client.get("/api", headers={"X-Tenant": "b"})).status_code == 200
        # No header: keyed by IP, so dropping the header is no way around the limit.
        assert (await client.get("/api")).status_code == 200
        assert (await client.get("/api")).status_code == 429


async def test_redis_backend_is_shared_by_two_gateways(redis_settings: RedisSettings) -> None:
    redis = {"url": redis_settings.url, "prefix": redis_settings.prefix, "timeout": 0.5}
    policy = {"limit": 4, "window": 60, "backend": "redis"}
    async with gateway(policy, redis=redis) as one, gateway(policy, redis=redis) as two:
        statuses = [(await (one if i % 2 else two).get("/api")).status_code for i in range(6)]
    assert statuses == [200] * 4 + [429] * 2


@pytest.mark.parametrize(("on_error", "status"), [("allow", 200), ("deny", 503)])
async def test_redis_outage(on_error: str, status: int) -> None:
    redis = {"url": "redis://127.0.0.1:1/0", "timeout": 0.2}  # nothing listens on port 1
    policy = {"limit": 1, "window": 60, "backend": "redis", "on_error": on_error}
    async with gateway(policy, redis=redis) as client:
        for _ in range(3):
            resp = await client.get("/api")
            assert resp.status_code == status
            assert "x-ratelimit-limit" not in resp.headers  # no made-up numbers


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({}, "limit"),
        ({"limit": 0}, "limit"),
        ({"limit": 5, "window": 0}, "window"),
        ({"limit": 5, "algorithm": "leaky"}, "algorithm"),
        ({"limit": 5, "burst": 0}, "burst"),
        ({"limit": 5, "key": "cookie:x"}, "key"),
        ({"limit": 5, "backend": "redis"}, "needs a top-level redis"),
        ({"limit": 5, "on_error": "retry"}, "on_error"),
        ({"limit": 5, "per": 1}, "unknown"),
    ],
)
def test_invalid_rate_limit_config(change: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        parse_config(config(1, change))


def test_invalid_redis_config() -> None:
    with pytest.raises(ConfigError, match=r"redis\.url"):
        parse_config(config(1, {"limit": 1}, redis={"url": "http://x"}))
