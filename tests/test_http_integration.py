"""End-to-end behaviour: real HTTP client -> Sentinel -> fake upstream."""

import asyncio
import hashlib
import os
import socket
from collections.abc import AsyncIterator

import httpx
import pytest

from sentinel.config import Settings
from sentinel.http.proxy import HttpProxy
from sentinel.server import Server
from tests.fakes import FakeUpstream, Reply, Seen


@pytest.fixture
async def upstream() -> AsyncIterator[FakeUpstream]:
    async with FakeUpstream() as up:
        yield up


async def make_proxy(port: int, **overrides: float) -> Server:
    settings = Settings(upstream_port=port, **overrides)  # type: ignore[arg-type]
    server = Server(HttpProxy(settings), shutdown_grace=0.5)
    await server.start()
    return server


@pytest.fixture
async def client(upstream: FakeUpstream) -> AsyncIterator[httpx.AsyncClient]:
    proxy = await make_proxy(upstream.port)
    async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as c:
        yield c
    await proxy.shutdown()


# ---------------------------------------------------------------- happy paths


@pytest.mark.parametrize("method", ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
async def test_method_target_headers_and_body_pass_through(
    upstream: FakeUpstream, client: httpx.AsyncClient, method: str
) -> None:
    body = b"" if method in ("GET", "OPTIONS") else b'{"k": 1}'
    resp = await client.request(
        method, "/items/7?sort=desc&q=a%20b", content=body, headers={"X-Trace": "abc"}
    )
    assert resp.status_code == 200
    seen = upstream.seen[-1]
    assert seen.method == method
    assert seen.target == "/items/7?sort=desc&q=a%20b"
    assert seen.headers["x-trace"] == "abc"
    assert seen.body == body


async def test_status_and_response_headers_pass_through(
    upstream: FakeUpstream, client: httpx.AsyncClient
) -> None:
    upstream.routes["/teapot"] = lambda s: Reply(418, [("x-flavour", "earl grey")], b"short")
    resp = await client.get("/teapot")
    assert resp.status_code == 418
    assert resp.headers["x-flavour"] == "earl grey"
    assert resp.content == b"short"


async def test_head_has_length_but_no_body(
    upstream: FakeUpstream, client: httpx.AsyncClient
) -> None:
    upstream.routes["/doc"] = lambda s: Reply(200, [("content-length", "1234")])
    resp = await client.head("/doc")
    assert resp.status_code == 200
    assert resp.headers["content-length"] == "1234"
    assert resp.content == b""


@pytest.mark.parametrize("status", [204, 304])
async def test_bodiless_statuses(
    upstream: FakeUpstream, client: httpx.AsyncClient, status: int
) -> None:
    upstream.routes["/empty"] = lambda s: Reply(status)
    resp = await client.get("/empty")
    assert resp.status_code == status
    assert resp.content == b""


async def test_large_bodies_stream_intact_both_ways(
    upstream: FakeUpstream, client: httpx.AsyncClient
) -> None:
    blob = os.urandom(5 * 1024 * 1024)

    def reverse(seen: Seen) -> Reply:
        return Reply(body=seen.body[::-1])

    upstream.routes["/big"] = reverse
    resp = await client.post("/big", content=blob)
    assert hashlib.sha256(resp.content).digest() == hashlib.sha256(blob[::-1]).digest()


async def test_close_delimited_upstream_response(upstream: FakeUpstream) -> None:
    async def close_delimited(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npart1-")
        await writer.drain()
        await asyncio.sleep(0.05)
        writer.write(b"part2")
        await writer.drain()  # then the Server wrapper closes the socket = end of body

    upstream.raw["/stream"] = close_delimited
    proxy = await make_proxy(upstream.port)
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as c:
            resp = await c.get("/stream")
        assert resp.content == b"part1-part2"
    finally:
        await proxy.shutdown()


async def test_concurrent_requests(upstream: FakeUpstream, client: httpx.AsyncClient) -> None:
    upstream.routes["/echo"] = lambda s: Reply(body=s.target.encode())
    responses = await asyncio.gather(*(client.get(f"/echo?i={i}") for i in range(50)))
    assert [r.text for r in responses] == [f"/echo?i={i}" for i in range(50)]


async def test_missing_host_header_is_filled_for_http10(upstream: FakeUpstream) -> None:
    proxy = await make_proxy(upstream.port)
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
        writer.write(b"GET /old HTTP/1.0\r\n\r\n")
        await writer.drain()
        data = await asyncio.wait_for(reader.read(), timeout=5)  # 1.0: closes after reply
        assert data.startswith(b"HTTP/1.1 200")
        assert upstream.seen[-1].headers["host"] == f"127.0.0.1:{upstream.port}"
        writer.close()
    finally:
        await proxy.shutdown()


# ---------------------------------------------------------------- failure paths


async def test_upstream_down_gives_502() -> None:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
    proxy = await make_proxy(dead, connect_timeout=0.5)
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as c:
            resp = await c.get("/")
        assert resp.status_code == 502
    finally:
        await proxy.shutdown()


async def test_slow_upstream_gives_504(upstream: FakeUpstream) -> None:
    async def never_answers(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await asyncio.sleep(10)

    upstream.raw["/slow"] = never_answers
    proxy = await make_proxy(upstream.port, upstream_timeout=0.3)
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as c:
            resp = await c.get("/slow")
        assert resp.status_code == 504
    finally:
        await proxy.shutdown()


async def test_malformed_upstream_response_gives_502(upstream: FakeUpstream) -> None:
    async def garbage(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"this is not http\r\n\r\n")
        await writer.drain()

    upstream.raw["/garbage"] = garbage
    proxy = await make_proxy(upstream.port)
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as c:
            resp = await c.get("/garbage")
        assert resp.status_code == 502
    finally:
        await proxy.shutdown()


async def test_upstream_dying_mid_body_aborts_client_connection(upstream: FakeUpstream) -> None:
    async def truncated(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nonly-ten!!")
        await writer.drain()  # then the socket closes, 90 bytes short

    upstream.raw["/truncated"] = truncated
    proxy = await make_proxy(upstream.port)
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as c:
            with pytest.raises(httpx.RemoteProtocolError):
                await c.get("/truncated")
    finally:
        await proxy.shutdown()


async def test_streamed_body_over_limit_gives_413(upstream: FakeUpstream) -> None:
    proxy = await make_proxy(upstream.port, max_body_bytes=1000)

    async def too_much() -> AsyncIterator[bytes]:
        for _ in range(10):
            yield b"x" * 200

    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as c:
            resp = await c.post("/upload", content=too_much())
        assert resp.status_code == 413
    finally:
        await proxy.shutdown()
