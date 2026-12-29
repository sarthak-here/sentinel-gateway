"""Asyncio TCP server with connection tracking and graceful shutdown."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Awaitable, Callable

log = logging.getLogger(__name__)

Handler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


class Server:
    """Accepts TCP connections and runs ``handler`` for each one in its own task.

    Shutdown is graceful: stop accepting, give in-flight connections up to
    ``shutdown_grace`` seconds to finish, then cancel whatever is left.
    """

    def __init__(
        self,
        handler: Handler,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        shutdown_grace: float = 10.0,
    ) -> None:
        self._handler = handler
        self._host = host
        self._port = port
        self._shutdown_grace = shutdown_grace
        self._server: asyncio.Server | None = None
        self._connections: set[asyncio.Task[None]] = set()
        self._stop = asyncio.Event()
        self._closed = False

    @property
    def port(self) -> int:
        """The bound port (useful when started with port 0)."""
        if self._server is None or not self._server.sockets:
            raise RuntimeError("server is not started")
        return int(self._server.sockets[0].getsockname()[1])

    @property
    def active_connections(self) -> int:
        return len(self._connections)

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._on_connect, self._host, self._port)
        log.info("listening on %s:%d", self._host, self.port)

    def request_stop(self) -> None:
        """Ask a running ``serve()`` to shut down. Safe to call from a signal handler."""
        self._stop.set()

    async def serve(self) -> None:
        """Start (if needed), run until stopped or cancelled, then shut down gracefully."""
        if self._server is None:
            await self.start()
        try:
            await self._stop.wait()
        finally:
            await self.shutdown()

    async def shutdown(self) -> None:
        if self._server is None or self._closed:
            return
        self._closed = True
        self._server.close()  # stop accepting new connections
        pending = set(self._connections)
        if pending:
            log.info("draining %d connection(s), grace %.1fs", len(pending), self._shutdown_grace)
            _, still_running = await asyncio.wait(pending, timeout=self._shutdown_grace)
            for task in still_running:
                task.cancel()
            if still_running:
                log.warning("cancelled %d connection(s) after grace period", len(still_running))
                await asyncio.gather(*still_running, return_exceptions=True)
        # On 3.12+ wait_closed() also waits for open connections, so it runs last.
        await self._server.wait_closed()
        # Handlers that own resources (e.g. upstream connection pools) release them now.
        aclose = getattr(self._handler, "aclose", None)
        if aclose is not None:
            await aclose()
        log.info("server stopped")

    async def _on_connect(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        assert task is not None
        self._connections.add(task)
        peer = writer.get_extra_info("peername")
        try:
            await self._handler(reader, writer)
        except Exception:
            log.exception("unhandled error in connection handler (peer=%s)", peer)
        finally:
            self._connections.discard(task)
            writer.close()
            with contextlib.suppress(OSError, asyncio.CancelledError):
                await writer.wait_closed()
