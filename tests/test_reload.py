"""Hot reload: config changes apply to new requests, never to in-flight ones,
and a broken config never replaces a working one."""

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest

from sentinel.config import Settings
from sentinel.gateway_config import ConfigHolder, load_config, watch_config
from sentinel.http.proxy import HttpProxy
from sentinel.server import Server
from tests.fakes import FakeUpstream, Reply


def write_config(path: Path, port: int) -> None:
    path.write_text(
        f"upstreams:\n  app:\n    targets: ['127.0.0.1:{port}']\n"
        "routes:\n  - path_prefix: /\n    upstream: app\n",
        encoding="utf-8",
    )


async def wait_for_version(holder: ConfigHolder, version: int) -> None:
    reloaded = asyncio.Event()
    holder.subscribe(lambda _: reloaded.set())
    async with asyncio.timeout(5):
        while holder.version < version:
            reloaded.clear()
            await reloaded.wait()


@pytest.fixture
async def env(
    tmp_path: Path,
) -> AsyncIterator[tuple[Path, ConfigHolder, FakeUpstream, FakeUpstream, httpx.AsyncClient]]:
    async with FakeUpstream() as a, FakeUpstream() as b:
        a.routes["/"] = lambda s: Reply(body=b"A")
        b.routes["/"] = lambda s: Reply(body=b"B")
        path = tmp_path / "gateway.yaml"
        write_config(path, a.port)
        holder = ConfigHolder(load_config(path), path)
        watcher = asyncio.create_task(watch_config(holder, interval=0.05))
        proxy = Server(HttpProxy(Settings(), holder))
        await proxy.start()
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as client:
            yield path, holder, a, b, client
        watcher.cancel()
        await proxy.shutdown()


async def test_file_change_switches_upstream(
    env: tuple[Path, ConfigHolder, FakeUpstream, FakeUpstream, httpx.AsyncClient],
) -> None:
    path, holder, _, b, client = env
    assert (await client.get("/")).text == "A"
    write_config(path, b.port)
    await wait_for_version(holder, 2)
    assert (await client.get("/")).text == "B"


async def test_invalid_config_is_rejected_and_old_one_kept(
    env: tuple[Path, ConfigHolder, FakeUpstream, FakeUpstream, httpx.AsyncClient],
) -> None:
    path, holder, _, _, client = env
    path.write_text("routes: [this is: not valid", encoding="utf-8")
    await asyncio.sleep(0.3)  # several poll intervals
    assert holder.version == 1
    path.write_text("upstreams: {}\nroutes: []\n", encoding="utf-8")  # valid YAML, bad config
    await asyncio.sleep(0.3)
    assert holder.version == 1
    assert (await client.get("/")).text == "A"


async def test_in_flight_request_keeps_its_snapshot(
    env: tuple[Path, ConfigHolder, FakeUpstream, FakeUpstream, httpx.AsyncClient],
) -> None:
    path, holder, a, b, client = env

    async def slow(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await asyncio.sleep(0.4)
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nslow-A")
        await writer.drain()

    a.raw["/slow"] = slow
    in_flight = asyncio.create_task(client.get("/slow"))
    await asyncio.sleep(0.1)  # request is now waiting on upstream A
    write_config(path, b.port)
    await wait_for_version(holder, 2)
    assert (await in_flight).text == "slow-A"  # finished on the old config
    assert (await client.get("/")).text == "B"  # new requests use the new one


async def test_listeners_are_notified(tmp_path: Path) -> None:
    path = tmp_path / "g.yaml"
    write_config(path, 1111)
    holder = ConfigHolder(load_config(path), path)
    seen: list[int] = []
    holder.subscribe(lambda cfg: seen.append(cfg.upstreams["app"].targets[0].port))
    write_config(path, 2222)
    assert await holder.reload()
    assert seen == [2222]
