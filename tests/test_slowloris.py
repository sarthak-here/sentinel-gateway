"""Slowloris: a whole-head deadline and a per-IP connection cap."""

import asyncio
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sentinel.config import Settings
from sentinel.http.proxy import HttpProxy
from sentinel.server import Server
from tests.fakes import FakeUpstream


@asynccontextmanager
async def gateway(**settings: float) -> AsyncIterator[int]:
    async with FakeUpstream() as app:
        proxy = Server(HttpProxy(Settings(upstream_port=app.port, **settings)))  # type: ignore[arg-type]
        await proxy.start()
        yield proxy.port
        await proxy.shutdown()


async def read_all(reader: asyncio.StreamReader) -> bytes:
    return await asyncio.wait_for(reader.read(), 5)


async def test_head_trickled_in_gets_408_at_the_deadline() -> None:
    # keepalive_timeout 2 s bounds each read; the client sends a byte every 0.2 s,
    # so without a head deadline it would be connected forever.
    async with gateway(keepalive_timeout=2, header_timeout=0.6) as port:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        start = time.monotonic()
        writer.write(b"GET / HTTP/1.1\r\nHost: x\r\n")

        async def drip() -> None:
            for _ in range(40):
                await asyncio.sleep(0.2)
                writer.write(b"X")
                await writer.drain()

        dripping = asyncio.create_task(drip())
        response = await read_all(reader)
        elapsed = time.monotonic() - start
        dripping.cancel()
        writer.close()
        assert response.startswith(b"HTTP/1.1 408 ")
        assert 0.5 < elapsed < 1.5


async def test_idle_keepalive_wait_is_not_a_slow_head() -> None:
    # Waiting *between* requests is the keep-alive timeout's job, not a 408.
    async with gateway(keepalive_timeout=3, header_timeout=0.3) as port:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        await asyncio.sleep(0.8)  # idle longer than header_timeout
        writer.write(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        await writer.drain()
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        assert head.startswith(b"HTTP/1.1 200 ")
        writer.close()


async def test_second_request_gets_its_own_deadline() -> None:
    async with gateway(keepalive_timeout=3, header_timeout=0.5) as port:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        for _ in range(3):  # each head arrives in two parts within its deadline
            writer.write(b"GET / HTTP/1.1\r\n")
            await writer.drain()
            await asyncio.sleep(0.3)
            writer.write(b"Host: x\r\n\r\n")
            await writer.drain()
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            assert head.startswith(b"HTTP/1.1 200 ")
            await asyncio.wait_for(reader.readexactly(2), 5)  # body "ok"
        writer.close()


async def test_connections_per_ip_are_capped() -> None:
    async with gateway(max_connections_per_ip=3) as port:
        held = [await asyncio.open_connection("127.0.0.1", port) for _ in range(3)]
        await asyncio.sleep(0.1)
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        assert await read_all(reader) == b""  # closed at once, nothing read or sent
        writer.close()
        held[0][1].close()  # free a slot
        await asyncio.sleep(0.1)
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        assert head.startswith(b"HTTP/1.1 200 ")
        for _, w in [*held[1:], (reader, writer)]:
            w.close()


async def test_per_ip_counter_does_not_leak() -> None:
    async with FakeUpstream() as app:
        handler = HttpProxy(Settings(upstream_port=app.port, max_connections_per_ip=2))
        proxy = Server(handler)
        await proxy.start()
        for _ in range(5):
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
            writer.write(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            await read_all(reader)
            writer.close()
        await asyncio.sleep(0.1)
        assert handler._connections_per_ip == {}
        await proxy.shutdown()
