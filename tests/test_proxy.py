import asyncio
import os
import socket
from collections.abc import AsyncIterator, Awaitable, Callable

import pytest

from sentinel.config import Settings, parse_address
from sentinel.proxy import TcpProxy
from sentinel.server import Server

Handler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()


async def upper_after_eof(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Reads the whole request until the client half-closes, then replies."""
    body = await reader.read()
    writer.write(body.upper())
    await writer.drain()


async def start(handler: Handler) -> Server:
    server = Server(handler, shutdown_grace=1)
    await server.start()
    return server


async def start_proxy(upstream_port: int, **overrides: float) -> Server:
    settings = Settings(upstream_port=upstream_port, **overrides)  # type: ignore[arg-type]
    return await start(TcpProxy(settings))


@pytest.fixture
async def echo_upstream() -> AsyncIterator[Server]:
    server = await start(echo)
    yield server
    await server.shutdown()


async def connect(server: Server) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    return await asyncio.open_connection("127.0.0.1", server.port)


async def test_round_trip(echo_upstream: Server) -> None:
    proxy = await start_proxy(echo_upstream.port)
    try:
        reader, writer = await connect(proxy)
        writer.write(b"ping")
        await writer.drain()
        assert await reader.readexactly(4) == b"ping"
        writer.close()
    finally:
        await proxy.shutdown()


async def test_large_payload_integrity_with_backpressure(echo_upstream: Server) -> None:
    proxy = await start_proxy(echo_upstream.port)
    payload = os.urandom(8 * 1024 * 1024)
    try:
        reader, writer = await connect(proxy)

        async def send() -> None:
            writer.write(payload)
            await writer.drain()
            writer.write_eof()

        sender = asyncio.create_task(send())
        received = await reader.read()  # until the proxy half-closes back to us
        await sender
        assert received == payload
        writer.close()
    finally:
        await proxy.shutdown()


async def test_half_close_is_forwarded() -> None:
    upstream = await start(upper_after_eof)
    proxy = await start_proxy(upstream.port)
    try:
        reader, writer = await connect(proxy)
        writer.write(b"hello ")
        writer.write(b"world")
        writer.write_eof()  # upstream only replies after it sees EOF
        assert await reader.read() == b"HELLO WORLD"
        writer.close()
    finally:
        await proxy.shutdown()
        await upstream.shutdown()


async def test_unreachable_upstream_closes_client() -> None:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead_port = s.getsockname()[1]  # closed again before the proxy dials it
    proxy = await start_proxy(dead_port, connect_timeout=0.5)
    try:
        reader, writer = await connect(proxy)
        assert await asyncio.wait_for(reader.read(), timeout=5) == b""
        writer.close()
    finally:
        await proxy.shutdown()


async def test_idle_connection_is_closed(echo_upstream: Server) -> None:
    proxy = await start_proxy(echo_upstream.port, idle_timeout=0.2)
    try:
        reader, writer = await connect(proxy)
        assert await asyncio.wait_for(reader.read(), timeout=5) == b""
        writer.close()
    finally:
        await proxy.shutdown()


async def test_slow_response_is_not_idle_while_upstream_streams() -> None:
    async def trickle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        for _ in range(5):  # 0.5s total, longer than the idle timeout
            writer.write(b".")
            await writer.drain()
            await asyncio.sleep(0.1)

    upstream = await start(trickle)
    proxy = await start_proxy(upstream.port, idle_timeout=0.3)
    try:
        reader, writer = await connect(proxy)
        assert await asyncio.wait_for(reader.read(), timeout=5) == b"....."
        writer.close()
    finally:
        await proxy.shutdown()
        await upstream.shutdown()


def test_parse_address() -> None:
    assert parse_address("0.0.0.0:8080") == ("0.0.0.0", 8080)
    assert parse_address("[::1]:9000") == ("::1", 9000)
    for bad in ("8080", "host:", ":80", "host:99999", "host:abc"):
        with pytest.raises(ValueError):
            parse_address(bad)
