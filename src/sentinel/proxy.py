"""Layer-4 (TCP) proxy: pipes bytes between a client and a single upstream."""

from __future__ import annotations

import asyncio
import contextlib
import logging

from sentinel.config import Settings

log = logging.getLogger(__name__)


class IdleTimeoutError(TimeoutError):
    """No bytes moved in either direction for ``idle_timeout`` seconds."""


class _Activity:
    """Last time any byte moved through the connection, shared by both directions."""

    __slots__ = ("last",)

    def __init__(self) -> None:
        self.last = asyncio.get_running_loop().time()

    def touch(self) -> None:
        self.last = asyncio.get_running_loop().time()


async def pipe(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    activity: _Activity,
    *,
    buffer_size: int,
    idle_timeout: float,
) -> int:
    """Copy bytes from ``reader`` to ``writer`` until EOF. Returns bytes copied.

    Backpressure: ``drain()`` blocks while the destination's write buffer is
    full, so we stop reading from a fast source until a slow sink catches up.
    On EOF the write side is half-closed so the peer sees end-of-stream while
    the opposite direction keeps flowing.
    """
    loop = asyncio.get_running_loop()
    total = 0
    while True:
        try:
            data = await asyncio.wait_for(reader.read(buffer_size), idle_timeout)
        except TimeoutError:
            # Only idle if the *other* direction was quiet too.
            if loop.time() - activity.last >= idle_timeout:
                raise IdleTimeoutError from None
            continue
        if not data:
            break
        activity.touch()
        writer.write(data)
        await writer.drain()
        total += len(data)
    if writer.can_write_eof():
        with contextlib.suppress(OSError):
            writer.write_eof()
    return total


class TcpProxy:
    """Connection handler that forwards each client connection to one upstream."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    async def __call__(
        self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter
    ) -> None:
        s = self._settings
        peer = client_writer.get_extra_info("peername")
        try:
            async with asyncio.timeout(s.connect_timeout):
                up_reader, up_writer = await asyncio.open_connection(
                    s.upstream_host, s.upstream_port
                )
        except (OSError, TimeoutError) as exc:
            log.warning(
                "upstream %s:%d unavailable for %s: %r", s.upstream_host, s.upstream_port, peer, exc
            )
            return  # Server closes the client connection.

        activity = _Activity()
        try:
            async with asyncio.TaskGroup() as tg:
                sent = tg.create_task(
                    pipe(
                        client_reader,
                        up_writer,
                        activity,
                        buffer_size=s.buffer_size,
                        idle_timeout=s.idle_timeout,
                    )
                )
                received = tg.create_task(
                    pipe(
                        up_reader,
                        client_writer,
                        activity,
                        buffer_size=s.buffer_size,
                        idle_timeout=s.idle_timeout,
                    )
                )
            log.debug("closed %s: sent=%d received=%d", peer, sent.result(), received.result())
        except* IdleTimeoutError:
            log.info("closing idle connection %s", peer)
        except* OSError as group:
            log.info("connection %s ended with error: %r", peer, group.exceptions[0])
        finally:
            up_writer.close()
            with contextlib.suppress(OSError, asyncio.CancelledError):
                await up_writer.wait_closed()
