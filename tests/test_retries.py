"""Retries: when they happen, when they must not, and what limits them."""

import asyncio
import time
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Any

import httpx
import pytest

from sentinel.config import Settings
from sentinel.gateway_config import ConfigHolder, parse_config
from sentinel.http.proxy import HttpProxy
from sentinel.resilience import RetryBudget, backoff_delay
from sentinel.routing import RetryPolicy
from sentinel.server import Server
from tests.fakes import FakeUpstream, Reply


@asynccontextmanager
async def two_targets(
    route: dict[str, Any], **upstream: Any
) -> AsyncIterator[tuple[FakeUpstream, FakeUpstream, httpx.AsyncClient]]:
    """Target A is tried first (round-robin starts at A), B second."""
    async with AsyncExitStack() as stack:
        a = await stack.enter_async_context(FakeUpstream())
        b = await stack.enter_async_context(FakeUpstream())
        a.routes["/"] = lambda s: Reply(503, body=b"A down")
        b.routes["/"] = lambda s: Reply(200, body=b"B ok")
        raw = {
            "upstreams": {
                "app": {"targets": [f"127.0.0.1:{a.port}", f"127.0.0.1:{b.port}"], **upstream}
            },
            "routes": [{"path_prefix": "/", "upstream": "app", **route}],
        }
        server = Server(HttpProxy(Settings(), ConfigHolder(parse_config(raw))))
        await server.start()
        stack.push_async_callback(server.shutdown)
        client = await stack.enter_async_context(
            httpx.AsyncClient(base_url=f"http://127.0.0.1:{server.port}", timeout=10)
        )
        yield a, b, client


async def test_failed_attempt_is_retried_on_another_target() -> None:
    async with two_targets({"retries": {"attempts": 1}}) as (a, b, client):
        resp = await client.get("/")
        assert (resp.status_code, resp.text) == (200, "B ok")
        assert len(a.seen) == 1 and len(b.seen) == 1


async def test_post_is_never_retried() -> None:
    async with two_targets({"retries": {"attempts": 3}}) as (a, b, client):
        resp = await client.post("/", content=b"order #1")
        assert (resp.status_code, resp.text) == (503, "A down")  # upstream's own answer
        assert len(a.seen) == 1 and not b.seen


async def test_no_retries_configured_passes_the_error_through() -> None:
    async with two_targets({}) as (_a, b, client):
        assert (await client.get("/")).text == "A down"
        assert not b.seen


async def test_status_outside_on_status_is_not_retried() -> None:
    async with two_targets({"retries": {"attempts": 1, "on_status": [502]}}) as (_a, b, client):
        assert (await client.get("/")).status_code == 503
        assert not b.seen


async def test_per_try_timeout_moves_on_from_a_hung_target() -> None:
    route = {"timeout": 5, "retries": {"attempts": 1, "per_try_timeout": 0.2}}
    async with two_targets(route) as (a, _b, client):

        async def hang(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            await asyncio.sleep(10)

        a.raw["/"] = hang
        start = time.perf_counter()
        resp = await client.get("/")
        assert (resp.status_code, resp.text) == (200, "B ok")
        assert time.perf_counter() - start < 1.5


async def test_overall_deadline_caps_retries() -> None:
    route = {"timeout": 0.3, "retries": {"attempts": 5}}
    async with two_targets(route) as (a, b, client):

        async def hang(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            await asyncio.sleep(10)

        a.raw["/"] = hang
        b.raw["/"] = hang
        start = time.perf_counter()
        assert (await client.get("/")).status_code == 504
        assert time.perf_counter() - start < 1.5


async def test_retry_budget_stops_a_retry_storm() -> None:
    """Both targets fail. With a 0% budget only the 10-token reserve is spent."""
    route = {"retries": {"attempts": 1, "backoff_base": 0.001, "backoff_max": 0.001}}
    async with two_targets(route, retry_budget=0) as (a, b, client):
        b.routes["/"] = lambda s: Reply(503)
        for _ in range(30):
            assert (await client.get("/")).status_code == 503
        assert len(a.seen) + len(b.seen) == 30 + 10


# ---------------------------------------------------------------- unit


def test_backoff_is_full_jitter_under_an_exponential_cap() -> None:
    policy = RetryPolicy(backoff_base=0.1, backoff_max=0.5)
    assert backoff_delay(1, policy, rand=lambda: 1.0) == pytest.approx(0.1)
    assert backoff_delay(2, policy, rand=lambda: 1.0) == pytest.approx(0.2)
    assert backoff_delay(5, policy, rand=lambda: 1.0) == pytest.approx(0.5)  # capped
    assert backoff_delay(3, policy, rand=lambda: 0.0) == 0.0  # jitter reaches zero


def test_budget_allows_ratio_of_traffic_after_reserve() -> None:
    budget = RetryBudget(ratio=0.2, reserve=1)
    retries = 0
    for _ in range(100):
        budget.on_request()
        retries += budget.spend()
    assert 19 <= retries <= 21  # about 20% of 100 requests
