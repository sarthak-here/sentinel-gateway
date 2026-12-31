"""A scriptable fake upstream for integration tests.

Most routes answer through h11 (well-formed HTTP). ``raw`` routes write exact
bytes so tests can simulate broken, slow or close-delimited upstreams.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

import h11

from sentinel.server import Server


@dataclass
class Seen:
    method: str
    target: str
    headers: dict[str, str]
    body: bytes
    raw_headers: list[tuple[str, str]] = field(default_factory=list)  # keeps duplicates


@dataclass
class Reply:
    status: int = 200
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""


RawHandler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]
Route = Callable[[Seen], Reply]
# Fault hook: return "drop" (close without answering), "hang" (never answer),
# a Reply to send instead, or None to behave normally.
Fault = Callable[[Seen], "str | Reply | None"]


class FakeUpstream:
    """Keep-alive HTTP/1.1 server.

    ``drop_reused_requests=True`` reproduces the keep-alive race: a second request
    arriving on an existing connection is read and the connection is closed with
    no response, as when the upstream's idle timeout fires just as the request
    arrives. To the proxy this is a pooled connection that looked fine but was stale.
    """

    def __init__(self, *, drop_reused_requests: bool = False) -> None:
        self.seen: list[Seen] = []
        self.routes: dict[str, Route] = {}
        self.raw: dict[str, RawHandler] = {}
        self.connections = 0  # TCP connections accepted
        self.drop_reused_requests = drop_reused_requests
        self.fault: Fault | None = None
        self.server = Server(self._handle, shutdown_grace=0.5)

    @property
    def port(self) -> int:
        return self.server.port

    async def __aenter__(self) -> FakeUpstream:
        await self.server.start()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.server.shutdown()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        conn = h11.Connection(h11.SERVER)
        served = 0
        while True:
            parsed = await self._read_request(conn, reader)
            if parsed is None:
                return
            if served and self.drop_reused_requests:
                return  # close without answering
            served += 1
            request, body = parsed
            path = request.target.split(b"?")[0].decode()
            if path in self.raw:  # raw routes own the socket from here on
                await self.raw[path](reader, writer)
                return
            seen = Seen(
                method=request.method.decode(),
                target=request.target.decode(),
                headers={k.decode(): v.decode() for k, v in request.headers},
                body=body,
                raw_headers=[(k.decode(), v.decode()) for k, v in request.headers],
            )
            self.seen.append(seen)
            injected = self.fault(seen) if self.fault else None
            if injected == "drop":
                return
            if injected == "hang":
                await asyncio.sleep(3600)
            reply = (
                injected
                if isinstance(injected, Reply)
                else self.routes.get(path, lambda s: Reply(body=b"ok"))(seen)
            )
            await self._send_reply(conn, writer, request, reply)
            if conn.our_state is not h11.DONE or conn.their_state is not h11.DONE:
                return
            conn.start_next_cycle()

    @staticmethod
    async def _read_request(
        conn: h11.Connection, reader: asyncio.StreamReader
    ) -> tuple[h11.Request, bytes] | None:
        request: h11.Request | None = None
        body = b""
        while True:
            try:
                event = conn.next_event()
            except h11.RemoteProtocolError:
                return None  # the proxy aborted mid-request (e.g. after a 413)
            if event is h11.NEED_DATA:
                conn.receive_data(await reader.read(65536))
            elif isinstance(event, h11.Request):
                request = event
            elif isinstance(event, h11.Data):
                body += event.data
            elif isinstance(event, h11.EndOfMessage):
                assert request is not None
                return request, body
            else:  # ConnectionClosed
                return None

    @staticmethod
    async def _send_reply(
        conn: h11.Connection, writer: asyncio.StreamWriter, request: h11.Request, reply: Reply
    ) -> None:
        headers = list(reply.headers)
        has_length = any(k.lower() == "content-length" for k, _ in headers)
        if not has_length and reply.status not in (204, 304):
            headers.append(("content-length", str(len(reply.body))))
        writer.write(conn.send(h11.Response(status_code=reply.status, headers=headers)) or b"")
        if reply.body and request.method != b"HEAD":
            writer.write(conn.send(h11.Data(data=reply.body)) or b"")
        writer.write(conn.send(h11.EndOfMessage()) or b"")
        await writer.drain()
