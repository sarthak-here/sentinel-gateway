"""Request smuggling: ambiguous framing is refused, and only one framing header
ever leaves the gateway in either direction."""

import asyncio
from collections.abc import AsyncIterator

import httpx
import pytest

from sentinel.config import Settings
from sentinel.http.headers import client_response_headers, upstream_request_headers
from sentinel.http.proxy import HttpProxy
from sentinel.server import Server
from tests.fakes import FakeUpstream

HEAD = b"POST / HTTP/1.1\r\nHost: x\r\n"


@pytest.fixture
async def gw() -> AsyncIterator[tuple[int, FakeUpstream]]:
    async with FakeUpstream() as app:
        proxy = Server(HttpProxy(Settings(upstream_port=app.port)))
        await proxy.start()
        yield proxy.port, app
        await proxy.shutdown()


async def exchange(port: int, raw: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(raw)
    await writer.drain()
    try:
        return await asyncio.wait_for(reader.read(), 5)  # until the gateway closes
    finally:
        writer.close()


async def test_cl_te_with_a_smuggled_request_is_refused(gw: tuple[int, FakeUpstream]) -> None:
    # A CL-trusting upstream would read 6 bytes ("0\r\n\r\nG")... and a TE-trusting
    # one would see the body end at "0\r\n\r\n" and take "GET /admin" as the next
    # request. Either way the two parsers disagree; the gateway must not forward it.
    port, app = gw
    smuggled = b"GET /admin HTTP/1.1\r\nHost: x\r\n\r\n"
    raw = HEAD + b"Content-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" + smuggled
    response = await exchange(port, raw)
    assert response.startswith(b"HTTP/1.1 400 ")
    assert response.count(b"HTTP/1.1 ") == 1  # connection closed, nothing else answered
    assert not app.seen


@pytest.mark.parametrize(
    ("raw", "status"),
    [
        (HEAD + b"Transfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n", 400),
        (
            b"POST / HTTP/1.0\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            400,
        ),
        # Refused by h11 itself (recorded so a parser change cannot slip by):
        (HEAD + b"Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n", 501),
        (HEAD + b"Transfer-Encoding: gzip, chunked\r\n\r\n", 501),
        (HEAD + b"Transfer-Encoding: xchunked\r\n\r\n", 501),
        (HEAD + b"Transfer-Encoding : chunked\r\n\r\n0\r\n\r\n", 400),
        (HEAD + b"Content-Length: 1\r\nContent-Length: 2\r\n\r\nab", 400),
        (HEAD + b"Content-Length: +2\r\n\r\nab", 400),
        (HEAD + b"Content-Length: 0x2\r\n\r\nab", 400),
        (HEAD + b"Transfer-Encoding: chunked\r\n\r\n2 x\r\nab\r\n0\r\n\r\n", 400),
        (b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400),
        (b"GET / HTTP/1.1\r\nHost: x\r\nX-A: a\x00b\r\n\r\n", 400),
    ],
    ids=[
        "te-then-cl",
        "te-in-http10",
        "te-repeated",
        "te-list",
        "te-unknown",
        "space-before-colon",
        "cl-differ",
        "cl-plus",
        "cl-hex",
        "bad-chunk-size",
        "two-hosts",
        "nul-in-value",
    ],
)
async def test_ambiguous_framing_is_refused(
    gw: tuple[int, FakeUpstream], raw: bytes, status: int
) -> None:
    port, app = gw
    response = await exchange(port, raw)
    assert response.startswith(f"HTTP/1.1 {status} ".encode()), response[:60]
    assert not app.seen


@pytest.mark.parametrize(
    "raw",
    [
        HEAD + b"Content-Length: 2\r\nContent-Length: 2\r\n\r\nab",
        HEAD + b"Content-Length: 2, 2\r\n\r\nab",
        HEAD + b"Transfer-Encoding: Chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n",
        HEAD + b"Transfer-Encoding: chunked\r\n\r\n2;ext=1\r\nab\r\n0\r\n\r\n",
    ],
    ids=["cl-repeated-same", "cl-list-same", "te-uppercase", "chunk-extension"],
)
async def test_harmless_variants_reach_upstream_with_one_framing(
    gw: tuple[int, FakeUpstream], raw: bytes
) -> None:
    port, app = gw
    response = await exchange(port, raw.replace(HEAD, HEAD + b"Connection: close\r\n", 1))
    assert response.startswith(b"HTTP/1.1 200 ")
    framing = [
        n for n, _ in app.seen[-1].raw_headers if n in ("content-length", "transfer-encoding")
    ]
    assert len(framing) == 1
    assert app.seen[-1].body == b"ab"


def test_backstop_never_forwards_both_framings() -> None:
    # Independent of the rejection above: the header rewrite alone must not emit both.
    out = upstream_request_headers(
        [(b"host", b"x"), (b"content-length", b"6"), (b"transfer-encoding", b"chunked")],
        client_ip="1.2.3.4",
        proto="http",
        upstream_authority="u:1",
        trust_forwarded=False,
    )
    names = [n for n, _ in out]
    assert b"content-length" not in names
    assert names.count(b"transfer-encoding") == 1


def test_response_with_both_framings_loses_content_length() -> None:
    out = client_response_headers([(b"content-length", b"100"), (b"transfer-encoding", b"chunked")])
    assert b"content-length" not in [n for n, _ in out]


async def test_upstream_response_with_both_framings_is_delivered_correctly() -> None:
    async with FakeUpstream() as app:

        async def both(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nTransfer-Encoding: chunked\r\n\r\n"
                b"5\r\nhello\r\n0\r\n\r\n"
            )
            await writer.drain()
            writer.close()

        app.raw["/both"] = both
        proxy = Server(HttpProxy(Settings(upstream_port=app.port)))
        await proxy.start()
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as client:
            resp = await client.get("/both")
            assert resp.status_code == 200
            assert resp.content == b"hello"
            assert "content-length" not in resp.headers
        await proxy.shutdown()
