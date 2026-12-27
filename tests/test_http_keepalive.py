import asyncio
from collections.abc import AsyncIterator

import httpx
import pytest

from sentinel.config import Settings
from sentinel.http.proxy import HttpProxy
from sentinel.server import Server


async def chunked_upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Reads one request (any framing), replies with a chunked body echoing it."""
    head = await reader.readuntil(b"\r\n\r\n")
    lower = head.lower()
    body = b""
    if b"transfer-encoding: chunked" in lower:
        while (size := int((await reader.readline()).strip(), 16)) > 0:
            body += await reader.readexactly(size)
            await reader.readline()
        await reader.readline()
    elif b"content-length:" in lower:
        length = int(lower.split(b"content-length:")[1].split(b"\r\n")[0])
        body = await reader.readexactly(length)
    writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
    for part in (b"got:", body):
        if part:
            writer.write(b"%x\r\n%s\r\n" % (len(part), part))
            await writer.drain()
    writer.write(b"0\r\n\r\n")
    await writer.drain()


@pytest.fixture
async def proxy() -> AsyncIterator[Server]:
    upstream = Server(chunked_upstream)
    await upstream.start()
    srv = Server(HttpProxy(Settings(upstream_port=upstream.port, keepalive_timeout=0.5)))
    await srv.start()
    yield srv
    await srv.shutdown()
    await upstream.shutdown()


async def test_keep_alive_serves_many_requests_on_one_connection(proxy: Server) -> None:
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
    for i in range(3):
        writer.write(b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\n%d" % i)
        await writer.drain()
        head = await reader.readuntil(b"\r\n\r\n")
        assert head.startswith(b"HTTP/1.1 200")
        assert b"transfer-encoding: chunked" in head.lower()
        assert await reader.readuntil(b"0\r\n\r\n") == b"4\r\ngot:\r\n1\r\n%d\r\n0\r\n\r\n" % i
    writer.close()


async def test_connection_close_is_honoured(proxy: Server) -> None:
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
    writer.write(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
    await writer.drain()
    data = await asyncio.wait_for(reader.read(), timeout=5)  # server closes after reply
    assert data.startswith(b"HTTP/1.1 200")
    writer.close()


async def test_idle_keep_alive_connection_is_closed(proxy: Server) -> None:
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
    assert await asyncio.wait_for(reader.read(), timeout=5) == b""
    writer.close()


async def test_chunked_request_body_streams_through(proxy: Server) -> None:
    async def parts() -> AsyncIterator[bytes]:
        for p in (b"alpha-", b"beta-", b"gamma"):
            yield p

    async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as client:
        resp = await client.post("/upload", content=parts())  # no length -> chunked
    assert resp.text == "got:alpha-beta-gamma"


async def test_expect_100_continue(proxy: Server) -> None:
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
    writer.write(b"PUT /f HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n")
    await writer.drain()
    interim = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
    assert interim.startswith(b"HTTP/1.1 100")
    writer.write(b"data")
    await writer.drain()
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
    assert head.startswith(b"HTTP/1.1 200")
    writer.close()
