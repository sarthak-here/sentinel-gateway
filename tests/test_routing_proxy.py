"""Routing through the proxy: the right upstream gets the right (rewritten) path."""

from collections.abc import AsyncIterator

import httpx
import pytest

from sentinel.config import Settings
from sentinel.gateway_config import ConfigHolder, parse_config
from sentinel.http.proxy import HttpProxy
from sentinel.server import Server
from tests.fakes import FakeUpstream


@pytest.fixture
async def setup() -> AsyncIterator[tuple[httpx.AsyncClient, FakeUpstream, FakeUpstream]]:
    async with FakeUpstream() as users, FakeUpstream() as web:
        config = parse_config(
            {
                "upstreams": {
                    "users": {"targets": [f"127.0.0.1:{users.port}"]},
                    "web": {"targets": [f"127.0.0.1:{web.port}"]},
                },
                "routes": [
                    {
                        "host": "api.test",
                        "path_prefix": "/users",
                        "upstream": "users",
                        "strip_prefix": True,
                    },
                    {"host": "*.test", "path_prefix": "/", "upstream": "web"},
                ],
            }
        )
        proxy = Server(HttpProxy(Settings(), ConfigHolder(config)))
        await proxy.start()
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as client:
            yield client, users, web
        await proxy.shutdown()


async def test_routes_by_host_and_prefix_with_strip(
    setup: tuple[httpx.AsyncClient, FakeUpstream, FakeUpstream],
) -> None:
    client, users, web = setup
    resp = await client.get("/users/42?full=1", headers={"Host": "api.test"})
    assert resp.status_code == 200
    assert users.seen[-1].target == "/42?full=1"
    assert not web.seen


async def test_falls_back_to_wildcard_host(
    setup: tuple[httpx.AsyncClient, FakeUpstream, FakeUpstream],
) -> None:
    client, users, web = setup
    await client.get("/users/42", headers={"Host": "www.test"})
    assert web.seen[-1].target == "/users/42"  # not stripped: different route
    assert not users.seen


async def test_unknown_host_gets_404(
    setup: tuple[httpx.AsyncClient, FakeUpstream, FakeUpstream],
) -> None:
    client, _, _ = setup
    resp = await client.get("/", headers={"Host": "elsewhere.org"})
    assert resp.status_code == 404


async def test_dot_segment_bypass_is_rejected(
    setup: tuple[httpx.AsyncClient, FakeUpstream, FakeUpstream],
) -> None:
    client, users, web = setup
    for path in ("/users/../admin", "/users/%2e%2e/admin", "/users/./x"):
        # httpx would normalise the path itself, so send the raw target
        resp = await client.send(
            httpx.Request(
                "GET",
                f"{client.base_url}",
                headers={"Host": "api.test"},
                extensions={"target": path.encode()},
            )
        )
        assert resp.status_code == 400, path
    assert not users.seen and not web.seen
