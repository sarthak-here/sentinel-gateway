import asyncio

import pytest

from sentinel.server import Server


async def echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    while data := await reader.read(1024):
        writer.write(data)
        await writer.drain()


async def test_accepts_connections_and_runs_handler() -> None:
    server = Server(echo)
    await server.start()
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
        writer.write(b"hello")
        await writer.drain()
        assert await reader.readexactly(5) == b"hello"
        writer.close()
        await writer.wait_closed()
    finally:
        await server.shutdown()


async def test_shutdown_waits_for_in_flight_connections() -> None:
    started = asyncio.Event()

    async def slow(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        started.set()
        await asyncio.sleep(0.3)
        writer.write(b"done")
        await writer.drain()

    server = Server(slow, shutdown_grace=5)
    await server.start()
    reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
    await started.wait()

    await server.shutdown()

    assert await reader.read() == b"done"  # finished before the server stopped
    writer.close()


async def test_shutdown_cancels_connections_after_grace_period() -> None:
    cancelled = asyncio.Event()
    started = asyncio.Event()

    async def stuck(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        started.set()
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            cancelled.set()
            raise

    server = Server(stuck, shutdown_grace=0.2)
    await server.start()
    _, writer = await asyncio.open_connection("127.0.0.1", server.port)
    await started.wait()

    await asyncio.wait_for(server.shutdown(), timeout=5)

    assert cancelled.is_set()
    assert server.active_connections == 0
    writer.close()


async def test_refuses_new_connections_after_shutdown() -> None:
    server = Server(echo)
    await server.start()
    port = server.port
    await server.shutdown()
    with pytest.raises(OSError):
        await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), timeout=5)


async def test_serve_stops_on_request_stop() -> None:
    server = Server(echo)
    task = asyncio.create_task(server.serve())
    await asyncio.sleep(0.05)
    server.request_stop()
    await asyncio.wait_for(task, timeout=5)


async def test_handler_errors_are_contained() -> None:
    async def boom(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        raise ValueError("bad handler")

    server = Server(boom)
    await server.start()
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
        assert await reader.read() == b""  # connection closed, server still alive
        writer.close()
        _, writer2 = await asyncio.open_connection("127.0.0.1", server.port)
        writer2.close()
    finally:
        await server.shutdown()
