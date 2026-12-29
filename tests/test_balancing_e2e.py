"""Load balancing through the proxy across real (fake) upstream servers."""

import asyncio
from collections import Counter
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Any

import httpx

from sentinel.config import Settings
from sentinel.gateway_config import ConfigHolder, parse_config
from sentinel.http.proxy import HttpProxy
from sentinel.server import Server
from tests.fakes import FakeUpstream, Reply, Route


def _reply_with(body: bytes) -> Route:
    return lambda seen: Reply(body=body)


@asynccontextmanager
async def cluster(
    n: int, **upstream_opts: Any
) -> AsyncIterator[tuple[list[FakeUpstream], httpx.AsyncClient, HttpProxy]]:
    async with AsyncExitStack() as stack:
        ups = [await stack.enter_async_context(FakeUpstream()) for _ in range(n)]
        for i, up in enumerate(ups):
            up.routes["/"] = _reply_with(str(i).encode())
        raw = {
            "upstreams": {
                "app": {"targets": [f"127.0.0.1:{u.port}" for u in ups], **upstream_opts}
            },
            "routes": [{"path_prefix": "/", "upstream": "app"}],
        }
        proxy = HttpProxy(Settings(), ConfigHolder(parse_config(raw)))
        server = Server(proxy)
        await server.start()
        stack.push_async_callback(server.shutdown)
        client = await stack.enter_async_context(
            httpx.AsyncClient(base_url=f"http://127.0.0.1:{server.port}")
        )
        yield ups, client, proxy


async def test_round_robin_spreads_evenly() -> None:
    async with cluster(3) as (_, client, _):
        bodies = [(await client.get("/")).text for _ in range(9)]
    assert Counter(bodies) == {"0": 3, "1": 3, "2": 3}


async def test_least_connections_avoids_the_busy_target() -> None:
    async with cluster(2, balancer="least_connections") as (ups, client, _):
        gate = asyncio.Event()

        async def stuck(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            await gate.wait()
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nslow")
            await writer.drain()

        for up in ups:
            up.raw["/slow"] = stuck
        slow = asyncio.create_task(client.get("/slow"))  # occupies one target
        await asyncio.sleep(0.1)
        fast = [(await client.get("/")).text for _ in range(6)]
        assert len(set(fast)) == 1  # every quick request went to the idle target
        gate.set()
        assert (await slow).text == "slow"


async def test_consistent_hash_is_sticky_per_header_value() -> None:
    async with cluster(3, balancer="consistent_hash", hash_key="header:X-User") as (_, client, _):
        owners = {}
        for user in (f"user-{i}" for i in range(30)):
            first = (await client.get("/", headers={"X-User": user})).text
            again = {(await client.get("/", headers={"X-User": user})).text for _ in range(3)}
            assert again == {first}  # same user, same target every time
            owners[user] = first
        assert len(set(owners.values())) == 3  # and users are spread over all targets
        # no header -> round-robin fallback
        rr = [(await client.get("/")).text for _ in range(3)]
        assert sorted(rr) == ["0", "1", "2"]
