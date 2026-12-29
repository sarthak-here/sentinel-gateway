import asyncio

import httpx

from sentinel.config import Settings
from sentinel.http.headers import client_response_headers, upstream_request_headers
from sentinel.http.proxy import HttpProxy
from sentinel.server import Server
from tests.fakes import FakeUpstream, Reply

H = list[tuple[bytes, bytes]]


def names(headers: H) -> set[bytes]:
    return {n for n, _ in headers}


def get(headers: H, name: bytes) -> list[bytes]:
    return [v for n, v in headers if n == name]


def upstream(headers: H, trust: bool = False) -> H:
    return upstream_request_headers(
        headers,
        client_ip="203.0.113.7",
        proto="http",
        upstream_authority="10.0.0.1:9000",
        trust_forwarded=trust,
    )


def test_hop_by_hop_and_connection_listed_headers_are_removed() -> None:
    out = upstream(
        [
            (b"host", b"api.test"),
            (b"connection", b"keep-alive, X-Internal-Token"),
            (b"keep-alive", b"timeout=5"),
            (b"x-internal-token", b"secret"),
            (b"proxy-authorization", b"Basic abc"),
            (b"te", b"trailers"),
            (b"upgrade", b"h2c"),
            (b"accept", b"*/*"),
        ]
    )
    assert (
        names(out)
        & {
            b"connection",
            b"keep-alive",
            b"x-internal-token",
            b"proxy-authorization",
            b"te",
            b"upgrade",
        }
        == set()
    )
    assert get(out, b"accept") == [b"*/*"]


def test_untrusted_forwarded_headers_are_replaced() -> None:
    out = upstream(
        [
            (b"host", b"api.test"),
            (b"x-forwarded-for", b"1.2.3.4"),  # forged by the client
            (b"x-forwarded-proto", b"https"),
            (b"forwarded", b"for=1.2.3.4"),
        ]
    )
    assert get(out, b"x-forwarded-for") == [b"203.0.113.7"]
    assert get(out, b"x-forwarded-proto") == [b"http"]
    assert get(out, b"x-forwarded-host") == [b"api.test"]
    assert get(out, b"forwarded") == []


def test_trusted_forwarded_headers_are_appended() -> None:
    out = upstream(
        [
            (b"host", b"api.test"),
            (b"x-forwarded-for", b"1.2.3.4"),
            (b"x-forwarded-proto", b"https"),
        ],
        trust=True,
    )
    assert get(out, b"x-forwarded-for") == [b"1.2.3.4, 203.0.113.7"]
    assert get(out, b"x-forwarded-proto") == [b"https"]


def test_chunked_framing_is_redeclared_and_host_filled() -> None:
    out = upstream([(b"transfer-encoding", b"chunked")])
    assert get(out, b"transfer-encoding") == [b"chunked"]
    assert get(out, b"host") == [b"10.0.0.1:9000"]


def test_via_is_appended() -> None:
    assert get(upstream([(b"host", b"a"), (b"via", b"1.1 edge")]), b"via") == [
        b"1.1 edge, 1.1 sentinel"
    ]
    assert get(client_response_headers([]), b"via") == [b"1.1 sentinel"]


def test_response_hop_by_hop_removed() -> None:
    out = client_response_headers(
        [(b"connection", b"close"), (b"transfer-encoding", b"chunked"), (b"x-app", b"1")]
    )
    assert names(out) == {b"x-app", b"via"}


async def test_upstream_connection_close_does_not_close_client_connection() -> None:
    async with FakeUpstream() as up:
        up.routes["/"] = lambda s: Reply(headers=[("connection", "close")], body=b"hi")
        proxy = Server(HttpProxy(Settings(upstream_port=up.port)))
        await proxy.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
            for _ in range(2):  # second request works on the same client connection
                writer.write(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
                await writer.drain()
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
                assert b"connection: close" not in head.lower()
                assert await reader.readexactly(2) == b"hi"
            writer.close()
        finally:
            await proxy.shutdown()


async def test_upstream_sees_forwarding_headers_end_to_end() -> None:
    async with FakeUpstream() as up:
        proxy = Server(HttpProxy(Settings(upstream_port=up.port)))
        await proxy.start()
        try:
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as c:
                await c.get("/", headers={"X-Forwarded-For": "6.6.6.6"})
            seen = up.seen[-1].headers
            assert seen["x-forwarded-for"] == "127.0.0.1"
            assert seen["via"] == "1.1 sentinel"
        finally:
            await proxy.shutdown()
