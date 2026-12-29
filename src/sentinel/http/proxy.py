"""HTTP/1.1 reverse proxy: one h11 connection facing the client, one facing the upstream."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from http import HTTPStatus

import h11

from sentinel.config import Settings
from sentinel.gateway_config import ConfigHolder, GatewayConfig
from sentinel.http.limits import BodyCounter, BodyTooLargeError, check_declared_length
from sentinel.http.stream import H11Stream
from sentinel.routing import BadTargetError, Target, normalize_host, request_path

log = logging.getLogger(__name__)

Headers = list[tuple[bytes, bytes]]


class _RejectError(Exception):
    """Answer the client with an error status (only possible before the response starts)."""

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status


class HttpProxy:
    """Connection handler that routes HTTP/1.1 requests to upstreams by Host and path.

    Bodies are streamed chunk by chunk in both directions, so memory use per
    request stays bounded no matter how large the body is. Client connections
    are kept alive across requests whenever both sides finished cleanly.
    (Upstream connections are opened per request for now; pooling comes later.)
    """

    def __init__(self, settings: Settings, config: ConfigHolder | None = None) -> None:
        self._s = settings
        self._config = config or ConfigHolder(
            GatewayConfig.single(settings.upstream_host, settings.upstream_port)
        )

    async def __call__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        s = self._s
        client = H11Stream(
            h11.Connection(h11.SERVER, max_incomplete_event_size=s.max_header_bytes),
            reader,
            writer,
            max_header_bytes=s.max_header_bytes,
        )
        while True:
            try:
                # Between requests the client may sit idle up to keepalive_timeout.
                event = await client.next_event(s.keepalive_timeout)
            except TimeoutError:
                return
            except h11.RemoteProtocolError as exc:
                await self._reject(client, exc.error_status_hint, str(exc))
                return
            if not isinstance(event, h11.Request):
                return  # ConnectionClosed: client went away cleanly
            if not await self._exchange(client, event) or not client.reusable():
                return  # error, "Connection: close", or HTTP/1.0 without keep-alive
            client.conn.start_next_cycle()

    async def _exchange(self, client: H11Stream, request: h11.Request) -> bool:
        """Proxy one request/response. Returns True if it completed cleanly."""
        s = self._s
        try:
            check_declared_length(request.headers, s.max_body_bytes)
            path = request_path(request.target)
        except BodyTooLargeError as exc:
            await self._reject(client, exc.status_code, str(exc))
            return False
        except BadTargetError as exc:
            await self._reject(client, 400, str(exc))
            return False

        config = self._config.current  # one snapshot for the whole request
        host = normalize_host(next((v for n, v in request.headers if n == b"host"), None))
        route = config.router.match(host, path)
        if route is None:
            await self._reject(client, 404, f"no route for host={host!r} path={path!r}")
            return False
        target = config.upstreams[route.upstream].targets[0]  # load balancing comes later
        request = h11.Request(
            method=request.method,
            target=route.rewrite(request.target),
            headers=request.headers,
            http_version=request.http_version,
        )

        if client.conn.they_are_waiting_for_100_continue:
            # The client holds its body until we say go. We have already accepted
            # the head (size limits passed), so tell it to send the body.
            await client.send(h11.InformationalResponse(status_code=100, headers=[]))

        try:
            async with asyncio.timeout(s.connect_timeout):
                up_reader, up_writer = await asyncio.open_connection(target.host, target.port)
        except (OSError, TimeoutError) as exc:
            log.warning("upstream %s connect failed: %r", target, exc)
            await self._reject(client, 502, "upstream unavailable")
            return False

        upstream = H11Stream(
            h11.Connection(h11.CLIENT), up_reader, up_writer, max_header_bytes=s.max_header_bytes
        )
        try:
            return await self._forward(client, upstream, request, target)
        finally:
            up_writer.close()
            with contextlib.suppress(OSError, asyncio.CancelledError):
                await up_writer.wait_closed()

    async def _forward(
        self, client: H11Stream, upstream: H11Stream, request: h11.Request, target: Target
    ) -> bool:
        try:
            await self._send_request(client, upstream, request, target)
            response = await self._read_response_head(upstream)
        except _RejectError as exc:
            log.warning("rejecting: %s", exc)
            await self._reject(client, exc.status, str(exc))
            return False
        await client.send(
            h11.Response(
                status_code=response.status_code,
                headers=list(response.headers),
                reason=response.reason,
            )
        )
        return await self._stream_response(client, upstream)

    async def _send_request(
        self, client: H11Stream, upstream: H11Stream, request: h11.Request, target: Target
    ) -> None:
        """Send the request head, then stream the body chunk by chunk."""
        s = self._s
        try:
            await upstream.send(
                h11.Request(
                    method=request.method,
                    target=request.target,
                    headers=self._request_headers(request, target),
                )
            )
            counter = BodyCounter(s.max_body_bytes)
            while True:
                event = await client.next_event(s.idle_timeout)
                if isinstance(event, h11.Data):
                    counter.add(len(event.data))
                    await upstream.send(h11.Data(data=event.data))
                elif isinstance(event, h11.EndOfMessage):
                    await upstream.send(h11.EndOfMessage())
                    return
                else:
                    raise h11.RemoteProtocolError(f"unexpected {event!r}", 400)
        except BodyTooLargeError as exc:
            raise _RejectError(exc.status_code, str(exc)) from None
        except h11.RemoteProtocolError as exc:
            raise _RejectError(exc.error_status_hint, str(exc)) from None
        except TimeoutError:
            raise _RejectError(408, "request body timeout") from None
        except (OSError, h11.LocalProtocolError) as exc:
            raise _RejectError(502, f"upstream write failed: {exc!r}") from None

    async def _stream_response(self, client: H11Stream, upstream: H11Stream) -> bool:
        """Stream the response body. The head is already sent, so on failure the
        only honest signal left is to abort the connection (the caller closes it)."""
        try:
            while True:
                event = await upstream.next_event(self._s.idle_timeout)
                if isinstance(event, h11.Data):
                    await client.send(h11.Data(data=event.data))
                elif isinstance(event, h11.EndOfMessage):
                    await client.send(h11.EndOfMessage())
                    return True
                else:
                    raise h11.RemoteProtocolError(f"unexpected {event!r}", 502)
        except (h11.ProtocolError, OSError, TimeoutError) as exc:
            log.warning("aborting response mid-stream: %r", exc)
            return False

    async def _read_response_head(self, upstream: H11Stream) -> h11.Response:
        try:
            async with asyncio.timeout(self._s.upstream_timeout):
                while True:
                    event = await upstream.next_event(None)
                    if isinstance(event, h11.Response):
                        return event
                    if not isinstance(event, h11.InformationalResponse):
                        raise _RejectError(502, f"unexpected {event!r}")
                    # Interim 1xx responses are not forwarded yet.
        except TimeoutError:
            raise _RejectError(504, "upstream response timeout") from None
        except (h11.RemoteProtocolError, OSError) as exc:
            raise _RejectError(502, f"bad upstream response: {exc!r}") from None

    def _request_headers(self, request: h11.Request, target: Target) -> Headers:
        # Expect: 100-continue was answered by us; don't make the upstream wait for it.
        headers: Headers = [(n, v) for n, v in request.headers if n != b"expect"]
        if not any(name == b"host" for name, _ in headers):  # HTTP/1.0 clients may omit it
            headers.append((b"host", target.authority.encode()))
        return headers

    async def _reject(self, client: H11Stream, status: int, detail: str) -> None:
        """Send a short error response with Connection: close, if still possible."""
        log.info("rejecting request with %d: %s", status, detail)
        body = f"{status} {HTTPStatus(status).phrase}\n".encode()
        with contextlib.suppress(h11.LocalProtocolError, OSError):
            await client.send(
                h11.Response(
                    status_code=status,
                    headers=[
                        (b"content-type", b"text/plain; charset=utf-8"),
                        (b"content-length", str(len(body)).encode()),
                        (b"connection", b"close"),
                    ],
                ),
                h11.Data(data=body),
                h11.EndOfMessage(),
            )
        if client.conn.their_state not in (h11.DONE, h11.CLOSED, h11.MUST_CLOSE):
            # The client may still be sending a body we will never read.
            await client.lingering_close()
