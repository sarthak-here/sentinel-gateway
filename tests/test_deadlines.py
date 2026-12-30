"""Per-route deadlines and deadline propagation."""

import asyncio
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx

from sentinel.config import Settings
from sentinel.gateway_config import ConfigHolder, parse_config
from sentinel.http.proxy import HttpProxy
from sentinel.server import Server
from tests.fakes import FakeUpstream


@asynccontextmanager
async def gateway(
    up: FakeUpstream, route: dict[str, Any], **upstream: Any
) -> AsyncIterator[httpx.AsyncClient]:
    raw = {
        "upstreams": {"app": {"targets": [f"127.0.0.1:{up.port}"], **upstream}},
        "routes": [{"path_prefix": "/", "upstream": "app", **route}],
    }
    server = Server(HttpProxy(Settings(), ConfigHolder(parse_config(raw))))
    await server.start()
    try:
        async with httpx.AsyncClient(
            base_url=f"http://127.0.0.1:{server.port}", timeout=10
        ) as client:
            yield client
    finally:
        await server.shutdown()


async def hang(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await asyncio.sleep(10)


async def test_route_timeout_overrides_the_default() -> None:
    async with FakeUpstream() as up, gateway(up, {"timeout": 0.3}) as client:
        up.raw["/hang"] = hang
        start = time.perf_counter()
        resp = await client.get("/hang")
        assert resp.status_code == 504
        assert time.perf_counter() - start < 2  # not the 30 s gateway default


async def test_remaining_deadline_is_sent_upstream() -> None:
    async with FakeUpstream() as up, gateway(up, {"timeout": 5}) as client:
        await client.get("/")
        sent = int(up.seen[-1].headers["x-request-timeout-ms"])
        assert 4000 < sent <= 5000


async def test_client_can_shorten_but_not_extend_the_deadline() -> None:
    async with FakeUpstream() as up, gateway(up, {"timeout": 5}) as client:
        await client.get("/", headers={"X-Request-Timeout-Ms": "200"})
        assert int(up.seen[-1].headers["x-request-timeout-ms"]) <= 200
        await client.get("/", headers={"X-Request-Timeout-Ms": "999999"})
        assert int(up.seen[-1].headers["x-request-timeout-ms"]) <= 5000


async def test_client_shortened_deadline_is_enforced() -> None:
    async with FakeUpstream() as up, gateway(up, {"timeout": 30}) as client:
        up.raw["/hang"] = hang
        start = time.perf_counter()
        resp = await client.get("/hang", headers={"X-Request-Timeout-Ms": "300"})
        assert resp.status_code == 504
        assert time.perf_counter() - start < 2


async def test_waiting_for_a_pool_slot_spends_the_same_budget() -> None:
    pool = {"max_connections": 1, "acquire_timeout": 5}
    async with FakeUpstream() as up, gateway(up, {"timeout": 3}, pool=pool) as client:
        up.raw["/hang"] = hang
        first = asyncio.create_task(client.get("/hang"))  # holds the only slot for 3 s
        await asyncio.sleep(0.1)
        start = time.perf_counter()
        second = await client.get("/", headers={"X-Request-Timeout-Ms": "400"})
        assert second.status_code == 504  # its own deadline, not a 503 after 5 s
        assert time.perf_counter() - start < 1.5
        first.cancel()
