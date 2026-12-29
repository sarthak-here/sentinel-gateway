"""Per-target keep-alive connection pool for upstream HTTP/1.1 connections.

Why pool: opening a connection costs a TCP handshake (and later TLS), i.e.
extra round-trips and CPU on both sides. Reusing idle keep-alive connections
removes that from the request path.

Limits:
* ``max_connections`` caps connections *in use* per target (a semaphore), so a
  traffic spike queues at the gateway instead of overwhelming the upstream.
  A request that cannot get a slot within ``acquire_timeout`` gets 503.
* ``max_idle`` caps idle connections kept for reuse; extras are closed.
* Idle connections older than ``idle_timeout`` are discarded, because
  upstreams close idle keep-alive connections on their own schedule.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections import deque

import h11

from sentinel.http.stream import H11Stream
from sentinel.routing import PoolSettings, Target

log = logging.getLogger(__name__)


class PoolTimeoutError(Exception):
    """No connection slot became free within ``acquire_timeout``."""


class PooledConnection:
    __slots__ = ("idle_since", "reader", "reused", "stream", "writer")

    def __init__(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, stream: H11Stream
    ) -> None:
        self.reader = reader
        self.writer = writer
        self.stream = stream
        self.reused = False  # True once it has served a request before
        self.idle_since = 0.0

    def usable(self, now: float, idle_timeout: float) -> bool:
        # at_eof(): the upstream already closed its side while we held it idle.
        return not (
            self.reader.at_eof() or self.writer.is_closing() or now - self.idle_since > idle_timeout
        )

    def close(self) -> None:
        self.writer.close()


class ConnectionPool:
    def __init__(
        self,
        target: Target,
        settings: PoolSettings,
        *,
        connect_timeout: float,
        max_header_bytes: int,
    ) -> None:
        self.target = target
        self.settings = settings
        self._connect_timeout = connect_timeout
        self._max_header_bytes = max_header_bytes
        self._idle: deque[PooledConnection] = deque()
        self._slots = asyncio.Semaphore(settings.max_connections)
        self._closed = False
        self.active = 0  # connections currently serving a request
        self.opened = 0  # total connections ever opened (for tests and metrics)

    @property
    def idle(self) -> int:
        return len(self._idle)

    async def acquire(self, *, fresh: bool = False) -> PooledConnection:
        """Get a connection: a usable idle one (most recently used first), or a new one.

        ``fresh=True`` skips the idle list (used to retry after a stale reuse).
        """
        try:
            async with asyncio.timeout(self.settings.acquire_timeout):
                await self._slots.acquire()
        except TimeoutError:
            raise PoolTimeoutError(
                f"{self.target}: all {self.settings.max_connections} connections busy"
            ) from None
        try:
            conn = None if fresh else self._take_idle()
            if conn is None:
                conn = await self._connect()
        except BaseException:
            self._slots.release()
            raise
        self.active += 1
        return conn

    def release(self, conn: PooledConnection, *, reusable: bool) -> None:
        """Return a connection. ``reusable`` means the exchange finished cleanly
        and both sides allow keep-alive; anything else is closed."""
        self.active -= 1
        self._slots.release()
        if (
            reusable
            and not self._closed
            and len(self._idle) < self.settings.max_idle
            and not conn.writer.is_closing()
        ):
            conn.stream.conn.start_next_cycle()
            conn.reused = True
            conn.idle_since = asyncio.get_running_loop().time()
            self._idle.append(conn)
        else:
            conn.close()

    async def aclose(self) -> None:
        self._closed = True
        closing = list(self._idle)
        self._idle.clear()
        for conn in closing:
            conn.close()
        for conn in closing:
            with contextlib.suppress(OSError):
                await conn.writer.wait_closed()

    def _take_idle(self) -> PooledConnection | None:
        now = asyncio.get_running_loop().time()
        while self._idle:
            conn = self._idle.pop()  # LIFO: the warmest connection is least likely stale
            if conn.usable(now, self.settings.idle_timeout):
                return conn
            conn.close()
        return None

    async def _connect(self) -> PooledConnection:
        async with asyncio.timeout(self._connect_timeout):
            reader, writer = await asyncio.open_connection(self.target.host, self.target.port)
        self.opened += 1
        stream = H11Stream(
            h11.Connection(h11.CLIENT), reader, writer, max_header_bytes=self._max_header_bytes
        )
        return PooledConnection(reader, writer, stream)
