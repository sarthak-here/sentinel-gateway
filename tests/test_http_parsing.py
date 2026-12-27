import asyncio
from collections.abc import AsyncIterator

import h11
import pytest

from sentinel.http.limits import BodyCounter, BodyTooLargeError, check_declared_length
from sentinel.http.stream import H11Stream
from sentinel.server import Server

MAX_HEADER = 1024
MAX_BODY = 100


async def summarize(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Parse one request and reply with what was parsed, or a 4xx status."""
    stream = H11Stream(
        h11.Connection(h11.SERVER, max_incomplete_event_size=MAX_HEADER),
        reader,
        writer,
        max_header_bytes=MAX_HEADER,
    )
    try:
        request = await stream.next_event(read_timeout=5)
        assert isinstance(request, h11.Request)
        check_declared_length(request.headers, MAX_BODY)
        counter = BodyCounter(MAX_BODY)
        while isinstance(event := await stream.next_event(read_timeout=5), h11.Data):
            counter.add(len(event.data))
        status, body = 200, f"{request.method.decode()} {request.target.decode()} {counter.seen}"
    except h11.RemoteProtocolError as exc:
        status, body = exc.error_status_hint, "bad request"
    except BodyTooLargeError as exc:
        status, body = exc.status_code, "too large"
    payload = body.encode()
    await stream.send(
        h11.Response(
            status_code=status,
            headers=[("content-length", str(len(payload))), ("connection", "close")],
        ),
        h11.Data(data=payload),
        h11.EndOfMessage(),
    )
    if stream.conn.their_state is not h11.DONE:
        await stream.lingering_close()  # same as the proxy: avoid an RST eating the reply


async def raw_request(port: int, data: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(data)
    await writer.drain()
    response = await asyncio.wait_for(reader.read(), timeout=5)
    writer.close()
    return response


@pytest.fixture
async def server() -> AsyncIterator[Server]:
    srv = Server(summarize)
    await srv.start()
    yield srv
    await srv.shutdown()


async def test_parses_request_with_content_length(server: Server) -> None:
    resp = await raw_request(
        server.port, b"POST /items?x=1 HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello"
    )
    assert resp.startswith(b"HTTP/1.1 200")
    assert resp.endswith(b"POST /items?x=1 5")


async def test_parses_chunked_request(server: Server) -> None:
    resp = await raw_request(
        server.port,
        b"POST /up HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"3\r\nabc\r\n4\r\ndefg\r\n0\r\n\r\n",
    )
    assert resp.endswith(b"POST /up 7")


async def test_oversized_headers_get_431(server: Server) -> None:
    big = b"X-Big: " + b"a" * (MAX_HEADER * 2) + b"\r\n"
    resp = await raw_request(server.port, b"GET / HTTP/1.1\r\nHost: a\r\n" + big + b"\r\n")
    assert resp.startswith(b"HTTP/1.1 431")


async def test_malformed_request_gets_400(server: Server) -> None:
    resp = await raw_request(server.port, b"NOT A VALID REQUEST LINE\r\n\r\n")
    assert resp.startswith(b"HTTP/1.1 400")


async def test_declared_body_over_limit_gets_413(server: Server) -> None:
    resp = await raw_request(
        server.port, b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 101\r\n\r\n"
    )
    assert resp.startswith(b"HTTP/1.1 413")


async def test_streamed_chunked_body_over_limit_gets_413(server: Server) -> None:
    chunk = b"40\r\n" + b"z" * 64 + b"\r\n"
    resp = await raw_request(
        server.port,
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n" + chunk * 2,
    )
    assert resp.startswith(b"HTTP/1.1 413")


def test_body_counter() -> None:
    counter = BodyCounter(10)
    counter.add(10)
    with pytest.raises(BodyTooLargeError):
        counter.add(1)


async def test_trickled_oversized_headers_get_431(server: Server) -> None:
    """Head never completes; h11's incomplete-event limit must fire."""
    reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
    writer.write(b"GET / HTTP/1.1\r\nHost: a\r\n")
    for _ in range(MAX_HEADER // 64 * 2):
        writer.write(b"X-Pad: " + b"p" * 55 + b"\r\n")
        await writer.drain()
    resp = await asyncio.wait_for(reader.read(), timeout=5)
    assert resp.startswith(b"HTTP/1.1 431")
    writer.close()
