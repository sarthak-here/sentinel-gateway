import asyncio

import httpx

from sentinel.config import Settings
from sentinel.http.proxy import HttpProxy
from sentinel.server import Server


async def tiny_upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    head = await reader.readuntil(b"\r\n\r\n")
    line = head.split(b"\r\n", 1)[0]
    body = b"upstream saw: " + line
    writer.write(
        b"HTTP/1.1 201 Created\r\nContent-Length: %d\r\nX-Up: yes\r\n\r\n%s" % (len(body), body)
    )
    await writer.drain()


async def test_proxies_a_request_end_to_end() -> None:
    upstream = Server(tiny_upstream)
    await upstream.start()
    proxy = Server(HttpProxy(Settings(upstream_port=upstream.port)))
    await proxy.start()
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as client:
            resp = await client.get("/hello?a=1")
        assert resp.status_code == 201
        assert resp.headers["x-up"] == "yes"
        assert resp.text == "upstream saw: GET /hello?a=1 HTTP/1.1"
    finally:
        await proxy.shutdown()
        await upstream.shutdown()
