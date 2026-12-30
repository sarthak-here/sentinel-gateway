"""Bulkhead: one slow upstream must not starve the others."""

import asyncio
import time

import httpx
import pytest

from sentinel.config import Settings
from sentinel.gateway_config import ConfigError, ConfigHolder, parse_config
from sentinel.http.proxy import HttpProxy
from sentinel.server import Server
from tests.fakes import FakeUpstream, Reply


async def test_bulkhead_fails_fast_and_isolates_other_upstreams() -> None:
    gate = asyncio.Event()

    async def slow(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await gate.wait()
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nslow")
        await writer.drain()

    async with FakeUpstream() as reports, FakeUpstream() as users:
        reports.raw["/reports"] = slow
        users.routes["/users"] = lambda s: Reply(body=b"users ok")
        raw = {
            "upstreams": {
                "reports": {
                    "targets": [f"127.0.0.1:{reports.port}"],
                    "max_concurrent_requests": 2,
                },
                "users": {"targets": [f"127.0.0.1:{users.port}"]},
            },
            "routes": [
                {"path_prefix": "/reports", "upstream": "reports"},
                {"path_prefix": "/users", "upstream": "users"},
            ],
        }
        server = Server(HttpProxy(Settings(), ConfigHolder(parse_config(raw))))
        await server.start()
        try:
            async with httpx.AsyncClient(
                base_url=f"http://127.0.0.1:{server.port}", timeout=10
            ) as client:
                stuck = [asyncio.create_task(client.get("/reports")) for _ in range(2)]
                await asyncio.sleep(0.1)  # both slots taken

                start = time.perf_counter()
                rejected = await client.get("/reports")
                assert rejected.status_code == 503
                assert time.perf_counter() - start < 0.5  # immediate, no queueing

                assert (await client.get("/users")).text == "users ok"  # unaffected

                gate.set()
                assert [(await t).text for t in stuck] == ["slow", "slow"]
                reports.raw.pop("/reports")
                assert (await client.get("/reports")).status_code == 200  # slots released
        finally:
            await server.shutdown()


def test_bulkhead_config_validation() -> None:
    raw = {
        "upstreams": {"a": {"targets": ["127.0.0.1:1"], "max_concurrent_requests": 0}},
        "routes": [{"upstream": "a"}],
    }
    with pytest.raises(ConfigError, match="max_concurrent_requests"):
        parse_config(raw)
