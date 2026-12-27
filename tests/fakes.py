"""A scriptable fake upstream for integration tests.

Most routes answer through h11 (well-formed HTTP). ``raw`` routes write exact
bytes so tests can simulate broken, slow or close-delimited upstreams.
"""

from __future__ import annotations

import asyncio
import contextlib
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


@dataclass
class Reply:
    status: int = 200
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""


RawHandler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]
Route = Callable[[Seen], Reply]


class FakeUpstream:
    def __init__(self) -> None:
        self.seen: list[Seen] = []
        self.routes: dict[str, Route] = {}
        self.raw: dict[str, RawHandler] = {}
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
        # Peek at the request line to decide between a raw and an h11 route.
        line = await reader.readuntil(b"\r\n")
        path = line.split(b" ")[1].split(b"?")[0].decode()
        if path in self.raw:
            with contextlib.suppress(asyncio.IncompleteReadError):
                await reader.readuntil(b"\r\n\r\n")
            await self.raw[path](reader, writer)
            return

        conn = h11.Connection(h11.SERVER)
        conn.receive_data(line)
        request: h11.Request | None = None
        body = b""
        while True:
            try:
                event = conn.next_event()
            except h11.RemoteProtocolError:
                return  # the proxy aborted mid-request (e.g. after a 413)
            if event is h11.NEED_DATA:
                conn.receive_data(await reader.read(65536))
            elif isinstance(event, h11.Request):
                request = event
            elif isinstance(event, h11.Data):
                body += event.data
            elif isinstance(event, h11.EndOfMessage):
                break
            else:
                return
        assert request is not None
        seen = Seen(
            method=request.method.decode(),
            target=request.target.decode(),
            headers={k.decode(): v.decode() for k, v in request.headers},
            body=body,
        )
        self.seen.append(seen)
        route = self.routes.get(path, lambda s: Reply(body=b"ok"))
        reply = route(seen)
        headers = list(reply.headers)
        if not any(k.lower() == "content-length" for k, _ in headers) and reply.status not in (
            204,
            304,
        ):
            headers.append(("content-length", str(len(reply.body))))
        writer.write(conn.send(h11.Response(status_code=reply.status, headers=headers)) or b"")
        if reply.body and request.method != b"HEAD":
            writer.write(conn.send(h11.Data(data=reply.body)) or b"")
        writer.write(conn.send(h11.EndOfMessage()) or b"")
        await writer.drain()
