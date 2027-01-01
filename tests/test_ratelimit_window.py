"""Sliding-window limiting, and limits keyed by tenant (auth subject) and route."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
import pytest
import redis.asyncio as aioredis

from sentinel.auth.apikey import generate_key, hash_key
from sentinel.config import Settings
from sentinel.gateway_config import ConfigError, ConfigHolder, parse_config
from sentinel.http.proxy import HttpProxy
from sentinel.ratelimit import LocalLimiter, RedisLimiter, RedisSettings
from sentinel.routing import RateLimitPolicy
from sentinel.server import Server
from tests.fakes import FakeUpstream
from tests.redis_tools import redis_settings
from tests.test_ratelimit import Clock

__all__ = ["redis_settings"]

WINDOW = RateLimitPolicy(limit=10, window=1.0, algorithm="sliding_window")


def test_window_limit_and_retry_after() -> None:
    clock = Clock()
    limiter = LocalLimiter(clock=clock)
    assert all(limiter.hit("k", WINDOW).allowed for _ in range(10))
    denied = limiter.hit("k", WINDOW)
    assert not denied.allowed
    # Window full on its own: wait for it to end (1 s), then for the previous
    # window's weight to fall from 10 to 9 (0.1 s).
    assert denied.retry_after == pytest.approx(1.1)
    clock.now = 1.05  # estimate 10 * 0.95 = 9.5: one more would be 10.5
    late = limiter.hit("k", WINDOW)
    assert not late.allowed
    assert late.retry_after == pytest.approx(0.05)
    clock.now = 1.1  # estimate 9: one more fits
    assert limiter.hit("k", WINDOW).allowed


def test_no_double_burst_at_the_window_edge() -> None:
    """A fixed window resets at the boundary, so 10 requests just before it and
    10 just after all pass: 20 in 20 ms. The sliding estimate carries them over."""
    clock = Clock()
    limiter = LocalLimiter(clock=clock)
    clock.now = 0.99
    assert all(limiter.hit("k", WINDOW).allowed for _ in range(10))
    clock.now = 1.01
    assert sum(limiter.hit("k", WINDOW).allowed for _ in range(10)) == 0
    clock.now = 1.5  # half the previous window has slid out: room for 5
    assert sum(limiter.hit("k", WINDOW).allowed for _ in range(10)) == 5


def test_long_idle_forgets_everything() -> None:
    clock = Clock()
    limiter = LocalLimiter(clock=clock)
    for _ in range(10):
        limiter.hit("k", WINDOW)
    clock.now = 5.0
    assert sum(limiter.hit("k", WINDOW).allowed for _ in range(12)) == 10


async def test_redis_window(redis_settings: RedisSettings) -> None:
    limiter = RedisLimiter(redis_settings)
    policy = RateLimitPolicy(limit=5, window=60, algorithm="sliding_window", backend="redis")
    key = f"{redis_settings.prefix}:window"
    decisions = [await limiter.hit(key, policy) for _ in range(6)]
    assert [d.allowed for d in decisions] == [True] * 5 + [False]
    assert [d.remaining for d in decisions[:5]] == [4, 3, 2, 1, 0]
    # Rest of this window, plus 60 s * (1 - 4/5) for the carried-over estimate.
    assert 12 < decisions[-1].retry_after <= 72
    await limiter.aclose()


async def test_redis_window_carries_over_the_edge(redis_settings: RedisSettings) -> None:
    """Same edge test as above, against Redis's clock: fill the limit late in one
    1 s window, then try again just after the boundary."""
    client = aioredis.Redis.from_url(redis_settings.url)

    async def sleep_until(fraction: float) -> None:
        sec, usec = await client.time()
        into = (sec * 1000 + usec // 1000) % 1000 / 1000
        await asyncio.sleep((fraction - into) % 1.0)

    limiter = RedisLimiter(redis_settings)
    policy = RateLimitPolicy(limit=5, window=1.0, algorithm="sliding_window", backend="redis")
    key = f"{redis_settings.prefix}:edge"
    await sleep_until(0.85)
    assert all([(await limiter.hit(key, policy)).allowed for _ in range(5)])
    await sleep_until(0.05)  # next window: previous one still weighs ~0.95
    assert not (await limiter.hit(key, policy)).allowed
    await limiter.aclose()
    await client.aclose()


async def test_redis_window_is_atomic_across_nodes(redis_settings: RedisSettings) -> None:
    nodes = [RedisLimiter(redis_settings) for _ in range(4)]
    policy = RateLimitPolicy(limit=30, window=3600, algorithm="sliding_window", backend="redis")
    key = f"{redis_settings.prefix}:window-race"
    results = await asyncio.gather(*(nodes[i % 4].hit(key, policy) for i in range(300)))
    assert sum(d.allowed for d in results) == 30
    for node in nodes:
        await node.aclose()


# -------------------------------------------------------- tenant and route keys

ACME, GLOBEX = generate_key(), generate_key()


def tenant_config(port: int, limit: dict[str, Any], names: tuple[str | None, str | None]) -> Any:
    routes: list[dict[str, Any]] = []
    for prefix, name in zip(("/orders", "/invoices"), names, strict=True):
        route: dict[str, Any] = {
            "path_prefix": prefix,
            "upstream": "app",
            "auth": "keys",
            "rate_limit": limit,
        }
        if name:
            route["name"] = name
        routes.append(route)
    keys = [{"id": "acme", "sha256": hash_key(ACME)}, {"id": "globex", "sha256": hash_key(GLOBEX)}]
    return parse_config(
        {
            "upstreams": {"app": {"targets": [f"127.0.0.1:{port}"]}},
            "auth": {"keys": {"type": "api_key", "keys": keys}},
            "routes": routes,
        }
    )


@asynccontextmanager
async def gateway(
    limit: dict[str, Any], names: tuple[str | None, str | None] = (None, None)
) -> AsyncIterator[httpx.AsyncClient]:
    async with FakeUpstream() as app:
        proxy = Server(HttpProxy(Settings(), ConfigHolder(tenant_config(app.port, limit, names))))
        await proxy.start()
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as client:
            yield client
        await proxy.shutdown()


PER_TENANT = {"limit": 2, "window": 60, "algorithm": "sliding_window", "key": "subject"}


async def status(client: httpx.AsyncClient, path: str, key: str | None) -> int:
    headers = {"X-API-Key": key} if key else {}
    return (await client.get(path, headers=headers)).status_code


async def test_each_tenant_has_its_own_quota_per_route() -> None:
    async with gateway(PER_TENANT) as client:
        assert [await status(client, "/orders", ACME) for _ in range(3)] == [200, 200, 429]
        # Same IP, other tenant: untouched. Same tenant, other route: untouched.
        assert await status(client, "/orders", GLOBEX) == 200
        assert await status(client, "/invoices", ACME) == 200


async def test_routes_with_the_same_name_share_a_quota() -> None:
    async with gateway(PER_TENANT, names=("billing", "billing")) as client:
        assert await status(client, "/orders", ACME) == 200
        assert await status(client, "/invoices", ACME) == 200
        assert await status(client, "/orders", ACME) == 429
        assert await status(client, "/invoices", ACME) == 429


async def test_tenant_limit_runs_after_auth_and_ip_limit_before() -> None:
    async with gateway(PER_TENANT) as client:
        # Bad credentials are not a tenant: 401 every time, never counted.
        assert [await status(client, "/orders", "bad") for _ in range(4)] == [401] * 4
        assert await status(client, "/orders", ACME) == 200
    ip_limit = {"limit": 2, "window": 60}
    async with gateway(ip_limit) as client:
        # IP limit first: a credential-guessing client is cut off by the limiter.
        assert [await status(client, "/orders", "bad") for _ in range(4)] == [401, 401, 429, 429]


@pytest.mark.parametrize(
    ("limit", "message"),
    [
        ({"limit": 5, "algorithm": "sliding_window", "burst": 10}, "burst"),
    ],
)
def test_invalid_window_config(limit: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        tenant_config(1, limit, (None, None))


def test_subject_key_needs_auth() -> None:
    raw = {
        "upstreams": {"app": {"targets": ["127.0.0.1:1"]}},
        "routes": [{"upstream": "app", "rate_limit": {"limit": 1, "key": "subject"}}],
    }
    with pytest.raises(ConfigError, match="needs the route to have auth"):
        parse_config(raw)


def test_invalid_route_name() -> None:
    raw = {
        "upstreams": {"app": {"targets": ["127.0.0.1:1"]}},
        "routes": [{"upstream": "app", "name": "has space"}],
    }
    with pytest.raises(ConfigError, match="name"):
        parse_config(raw)
