"""Fault injection: flaky upstreams, with and without the resilience features.

Each target fails a seeded-random 30% of requests in one of three ways: a
503, a dropped connection, or a hang. The same fault sequence is replayed
with resilience off and on, so the difference is what the features buy.
"""

import asyncio
import random
import time
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Any

import httpx

from sentinel.config import Settings
from sentinel.gateway_config import ConfigHolder, parse_config
from sentinel.http.proxy import HttpProxy
from sentinel.server import Server
from tests.fakes import FakeUpstream, Reply, Seen

REQUESTS = 150


def flaky(seed: int, rate: float) -> Any:
    rng = random.Random(seed)

    def fault(seen: Seen) -> str | Reply | None:
        roll = rng.random()
        if roll >= rate:
            return None
        return ("drop", "hang", Reply(503))[int(roll / rate * 3)]

    return fault


@asynccontextmanager
async def flaky_cluster(
    route: dict[str, Any], upstream: dict[str, Any], rate: float = 0.3
) -> AsyncIterator[tuple[list[FakeUpstream], httpx.AsyncClient]]:
    async with AsyncExitStack() as stack:
        ups = [await stack.enter_async_context(FakeUpstream()) for _ in range(3)]
        for i, up in enumerate(ups):
            up.fault = flaky(seed=i, rate=rate)
        raw = {
            "upstreams": {"app": {"targets": [f"127.0.0.1:{u.port}" for u in ups], **upstream}},
            "routes": [{"path_prefix": "/", "upstream": "app", **route}],
        }
        server = Server(HttpProxy(Settings(), ConfigHolder(parse_config(raw))), shutdown_grace=0.2)
        await server.start()
        stack.push_async_callback(server.shutdown)
        client = await stack.enter_async_context(
            httpx.AsyncClient(base_url=f"http://127.0.0.1:{server.port}", timeout=10)
        )
        yield ups, client


async def success_rate(client: httpx.AsyncClient) -> float:
    async def one(i: int) -> bool:
        return (await client.get(f"/item/{i}")).status_code == 200

    results: list[bool] = []
    for batch in range(0, REQUESTS, 10):  # 10 concurrent at a time
        results += await asyncio.gather(*(one(i) for i in range(batch, batch + 10)))
    return sum(results) / len(results)


BASELINE_ROUTE = {"timeout": 0.5}
RESILIENT_ROUTE = {
    "timeout": 2,
    "retries": {"attempts": 2, "per_try_timeout": 0.25, "backoff_base": 0.01},
}
RESILIENT_UPSTREAM = {
    "retry_budget": 0.5,
    "circuit_breaker": {"failure_threshold": 5, "open_seconds": 0.5},
}


async def test_resilience_features_raise_availability_under_faults() -> None:
    async with flaky_cluster(BASELINE_ROUTE, {}) as (_, client):
        baseline = await success_rate(client)
    async with flaky_cluster(RESILIENT_ROUTE, RESILIENT_UPSTREAM) as (_, client):
        resilient = await success_rate(client)
    print(f"\nsuccess rate with 30% injected faults: {baseline:.1%} -> {resilient:.1%}")
    # Baseline measured ~81%, not 70%: even with retries off, a dropped connection on
    # a *reused* pooled connection is indistinguishable from a stale one, so the
    # always-on stale-connection retry recovers some of the drops.
    assert baseline < 0.85
    assert resilient > 0.95  # retries on other targets absorb almost all faults (~98.7%)


async def test_non_idempotent_requests_still_see_faults_but_are_never_duplicated() -> None:
    async with flaky_cluster(RESILIENT_ROUTE, RESILIENT_UPSTREAM) as (ups, client):
        for i in range(40):
            await client.post("/orders", content=f"order-{i}".encode())
        bodies = [s.body for u in ups for s in u.seen]
        assert len(bodies) == len(set(bodies)) == 40  # each order reached exactly one target


async def test_breaker_stops_paying_the_timeout_for_a_hung_target() -> None:
    route = {"timeout": 2, "retries": {"attempts": 1, "per_try_timeout": 0.2}}
    upstream = {"circuit_breaker": {"failure_threshold": 2, "open_seconds": 30}}
    async with flaky_cluster(route, upstream, rate=0) as (ups, client):
        ups[0].fault = lambda s: "hang"  # one target hangs on every request

        async def timed_get() -> float:
            start = time.perf_counter()
            assert (await client.get("/")).status_code == 200  # retried elsewhere
            return time.perf_counter() - start

        early = [await timed_get() for _ in range(6)]  # hung target still in rotation
        late = [await timed_get() for _ in range(6)]  # its circuit is open now
        assert max(early) >= 0.2  # someone paid the per-try timeout
        assert max(late) < 0.15  # nobody does any more
        assert len(ups[0].seen) == 2  # it only got the requests that tripped the breaker
