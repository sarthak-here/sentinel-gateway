"""Drive an h11 connection over asyncio streams.

h11 is "sans-IO": it never touches sockets, it only turns bytes into events
and events into bytes. This adapter supplies the I/O.
"""

from __future__ import annotations

import asyncio
import contextlib

import h11

DEFAULT_READ_SIZE = 64 * 1024
DEFAULT_MAX_HEADER_BYTES = 16 * 1024

_HeadEvent = h11.Request | h11.Response | h11.InformationalResponse


class HeadersTooLargeError(h11.RemoteProtocolError):
    def __init__(self, size: int, limit: int) -> None:
        super().__init__(f"header block of ~{size} bytes exceeds {limit}", 431)


class HeadTimeoutError(h11.RemoteProtocolError):
    """The request head did not arrive in time (slowloris): answer 408."""

    def __init__(self, limit: float) -> None:
        super().__init__(f"request head not received within {limit:g} s", 408)


def header_block_size(event: _HeadEvent) -> int:
    """Approximate on-the-wire size of a request/response head."""
    if isinstance(event, h11.Request):
        start = len(event.method) + len(event.target) + 11  # "M T HTTP/1.1\r\n"
    else:
        start = len(event.reason) + 15  # "HTTP/1.1 200 R\r\n"
    return start + sum(len(n) + len(v) + 4 for n, v in event.headers) + 2


class H11Stream:
    def __init__(
        self,
        conn: h11.Connection,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        read_size: int = DEFAULT_READ_SIZE,
        max_header_bytes: int = DEFAULT_MAX_HEADER_BYTES,
    ) -> None:
        self.conn = conn
        self._reader = reader
        self._writer = writer
        self._read_size = read_size
        self._max_header_bytes = max_header_bytes
        # Extra headers for gateway-generated errors on the current request (e.g.
        # CORS, so browser code can read a 401 or 503 instead of a CORS failure).
        self.error_headers: list[tuple[bytes, bytes]] = []

    async def next_event(
        self, read_timeout: float | None, *, head_timeout: float | None = None
    ) -> h11.Event:
        """Return the next h11 event, reading from the socket as needed.

        ``read_timeout`` bounds each socket read (not the whole call), so a
        peer that keeps sending data slowly but steadily is not cut off.
        Raises ``h11.RemoteProtocolError`` on malformed input (including
        oversized headers, status hint 431) and ``TimeoutError`` if the peer
        goes quiet.

        Header size is checked twice: h11's ``max_incomplete_event_size``
        stops a head that trickles in without ever completing, but a complete
        oversized head arriving in a single read slips past it, so the parsed
        head is measured too.

        ``head_timeout`` (when waiting for a request) bounds the *whole* head,
        counted from its first byte. ``read_timeout`` alone cannot stop a
        slowloris client, which sends one header byte just before each read
        times out and holds the connection forever. Idle time before the first
        byte is still governed by ``read_timeout`` (the keep-alive wait).
        """
        loop = asyncio.get_running_loop()
        deadline = None
        if head_timeout is not None and self.conn.trailing_data[0]:
            deadline = loop.time() + head_timeout  # a pipelined head already started
        while True:
            event = self.conn.next_event()
            if event is h11.NEED_DATA:
                timeout = read_timeout
                if deadline is not None:
                    left = deadline - loop.time()
                    timeout = left if timeout is None else min(timeout, left)
                try:
                    data = await asyncio.wait_for(self._reader.read(self._read_size), timeout)
                except TimeoutError:
                    if deadline is not None and loop.time() >= deadline:
                        raise HeadTimeoutError(head_timeout or 0) from None
                    raise
                if head_timeout is not None and deadline is None and data:
                    deadline = loop.time() + head_timeout
                self.conn.receive_data(data)  # b"" signals EOF to h11
                continue
            if event is h11.PAUSED:
                # The peer pipelined another request; the caller must finish this
                # cycle and call start_next_cycle() before reading more.
                raise RuntimeError("next_event() called while h11 is paused")
            assert isinstance(event, h11.Event)
            if isinstance(event, _HeadEvent):
                size = header_block_size(event)
                if size > self._max_header_bytes:
                    raise HeadersTooLargeError(size, self._max_header_bytes)
            return event

    async def send(self, *events: h11.Event) -> None:
        """Serialize events, write them, and wait for the socket buffer to drain."""
        for event in events:
            data = self.conn.send(event)
            if data:
                self._writer.write(data)
        await self._writer.drain()

    def reusable(self) -> bool:
        """True when both sides finished the message cycle cleanly (keep-alive possible)."""
        return self.conn.our_state is h11.DONE and self.conn.their_state is h11.DONE

    async def lingering_close(self, linger: float = 2.0, max_bytes: int = 1024 * 1024) -> None:
        """Half-close, then discard what the peer is still sending, before closing.

        If we close a socket while unread request bytes sit in its receive
        buffer, the kernel answers with a TCP RST and the peer may lose the
        error response we just wrote (e.g. a 413 sent mid-upload). Reading and
        discarding for a bounded time/size lets the response arrive first;
        nginx calls this "lingering close".
        """
        if self._writer.can_write_eof():
            with contextlib.suppress(OSError):
                self._writer.write_eof()
        discarded = 0
        with contextlib.suppress(TimeoutError, OSError):
            async with asyncio.timeout(linger):
                while discarded < max_bytes:
                    data = await self._reader.read(self._read_size)
                    if not data:
                        return
                    discarded += len(data)
