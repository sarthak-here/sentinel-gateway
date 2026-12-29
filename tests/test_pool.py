"""Upstream connection pooling, end to end through the proxy."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx

from sentinel.config import Settings
from sentinel.gateway_config import ConfigHolder, parse_config
from sentinel.http.proxy import HttpProxy
from sentinel.routing import Target
from sentinel.server import Server
from tests.fakes import FakeUpstream


def config_for(port: int, **pool: Any) -> dict[str, Any]:
    return {
        "upstreams": {"app": {"targets": [f"127.0.0.1:{port}"], "pool": pool}},
        "routes": [{"path_prefix": "/", "upstream": "app"}],
    }


@asynccontextmanager
async def gateway(
    raw_config: dict[str, Any],
) -> AsyncIterator[tuple[HttpProxy, ConfigHolder, httpx.AsyncClient]]:
    holder = ConfigHolder(parse_config(raw_config))
    proxy = HttpProxy(Settings(), holder)
    server = Server(proxy)
    await server.start()
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{server.port}") as client:
            yield proxy, holder, client
    finally:
        await server.shutdown()  # also closes the pools


def pool_of(proxy: HttpProxy, port: int) -> Any:
    return proxy.registry.state("app", Target("127.0.0.1", port)).pool


async def test_sequential_requests_reuse_one_upstream_connection() -> None:
    async with FakeUpstream() as up, gateway(config_for(up.port)) as (proxy, _, client):
        for _ in range(5):
            assert (await client.get("/")).status_code == 200
        assert up.connections == 1
        assert pool_of(proxy, up.port).opened == 1


async def test_max_connections_queues_then_503s() -> None:
    release = asyncio.Event()

    async def slow(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await release.wait()
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        await writer.drain()

    async with (
        FakeUpstream() as up,
        gateway(config_for(up.port, max_connections=2, acquire_timeout=0.3)) as (_, _, client),
    ):
        up.raw["/slow"] = slow
        busy = [asyncio.create_task(client.get("/slow")) for _ in range(2)]
        await asyncio.sleep(0.1)  # both slots now held
        third = await client.get("/slow")  # waits acquire_timeout, then gives up
        assert third.status_code == 503
        release.set()
        assert [(await t).status_code for t in busy] == [200, 200]


async def test_idle_connections_are_capped_by_max_idle() -> None:
    gate = asyncio.Event()

    async def hold(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await gate.wait()
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        await writer.drain()
        await asyncio.sleep(1)  # keep the socket open so it could be pooled

    async with (
        FakeUpstream() as up,
        gateway(config_for(up.port, max_idle=1)) as (proxy, _, client),
    ):
        up.raw["/hold"] = hold
        tasks = [asyncio.create_task(client.get("/hold")) for _ in range(3)]
        await asyncio.sleep(0.1)
        gate.set()
        await asyncio.gather(*tasks)
        assert pool_of(proxy, up.port).idle <= 1


async def test_expired_idle_connection_is_replaced() -> None:
    async with (
        FakeUpstream() as up,
        gateway(config_for(up.port, idle_timeout=0.1)) as (proxy, _, client),
    ):
        await client.get("/")
        await asyncio.sleep(0.25)
        assert (await client.get("/")).status_code == 200
        assert pool_of(proxy, up.port).opened == 2


async def test_stale_connection_is_retried_for_idempotent_request() -> None:
    async with (
        FakeUpstream(drop_reused_requests=True) as up,
        gateway(config_for(up.port)) as (_, _, client),
    ):
        assert (await client.get("/a")).status_code == 200
        resp = await client.get("/b")  # reused connection is dropped -> retried fresh
        assert resp.status_code == 200
        assert [s.target for s in up.seen] == ["/a", "/b"]
        assert up.connections == 2


async def test_stale_connection_is_not_retried_when_body_cannot_be_replayed() -> None:
    async with (
        FakeUpstream(drop_reused_requests=True) as up,
        gateway(config_for(up.port)) as (_, _, client),
    ):
        assert (await client.get("/warm")).status_code == 200
        resp = await client.post("/submit", content=b"charge the card")
        assert resp.status_code == 502  # a POST is never sent twice
        assert up.connections == 1
        assert [s.target for s in up.seen] == ["/warm"]


async def test_reload_keeps_warm_pool_and_replaces_changed_one() -> None:
    async with FakeUpstream() as up, gateway(config_for(up.port)) as (proxy, holder, client):
        await client.get("/")
        before = pool_of(proxy, up.port)
        holder.apply(parse_config(config_for(up.port)))  # identical upstream
        assert pool_of(proxy, up.port) is before
        holder.apply(parse_config(config_for(up.port, max_idle=3)))  # pool settings changed
        assert pool_of(proxy, up.port) is not before
        assert (await client.get("/")).status_code == 200
