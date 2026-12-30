"""HTTP/1.1 reverse proxy: one h11 connection facing the client, one facing the upstream."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from http import HTTPStatus

import h11

from sentinel.config import Settings
from sentinel.gateway_config import ConfigHolder, GatewayConfig
from sentinel.http.headers import (
    client_deadline_ms,
    client_response_headers,
    upstream_request_headers,
    with_deadline,
)
from sentinel.http.limits import BodyCounter, BodyTooLargeError, check_declared_length
from sentinel.http.stream import H11Stream
from sentinel.pool import PoolTimeoutError
from sentinel.registry import TargetState, UpstreamRegistry
from sentinel.routing import BadTargetError, normalize_host, request_path

log = logging.getLogger(__name__)


class _RejectError(Exception):
    """Answer the client with an error status (only possible before the response starts)."""

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status


class _UpstreamIOError(_RejectError):
    """The upstream connection failed before any response byte arrived."""


class _DeadlineError(_RejectError):
    def __init__(self) -> None:
        super().__init__(504, "request deadline exceeded")


class _StaleConnectionError(Exception):
    """A reused pooled connection failed in a way that makes a retry safe."""


_IDEMPOTENT = frozenset({b"GET", b"HEAD", b"OPTIONS", b"PUT", b"DELETE", b"TRACE"})


def _has_body(request: h11.Request) -> bool:
    for name, value in request.headers:
        if name == b"transfer-encoding" or (name == b"content-length" and value != b"0"):
            return True
    return False


def _hash_key(spec: str, request: h11.Request, client_ip: str, path: str) -> bytes | None:
    """The value consistent hashing keys on. None (header missing) means round-robin."""
    if spec == "client_ip":
        return client_ip.encode()
    if spec == "path":
        return path.encode()
    name = spec.removeprefix("header:").lower().encode()
    return next((v for n, v in request.headers if n == name), None)


class HttpProxy:
    """Connection handler that routes HTTP/1.1 requests to upstreams by Host and path.

    Bodies are streamed chunk by chunk in both directions, so memory use per
    request stays bounded no matter how large the body is. Client connections
    are kept alive across requests whenever both sides finished cleanly, and
    upstream connections are pooled per target.
    """

    def __init__(self, settings: Settings, config: ConfigHolder | None = None) -> None:
        self._s = settings
        self._config = config or ConfigHolder(
            GatewayConfig.single(settings.upstream_host, settings.upstream_port)
        )
        self._registry = UpstreamRegistry(settings)
        self._registry.sync(self._config.current)
        self._config.subscribe(self._registry.sync)

    @property
    def registry(self) -> UpstreamRegistry:
        return self._registry

    async def aclose(self) -> None:
        """Close pooled upstream connections (called by Server on shutdown)."""
        await self._registry.aclose()

    async def __call__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        s = self._s
        peer = writer.get_extra_info("peername")
        client_ip = str(peer[0]) if peer else "unknown"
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
            if not await self._exchange(client, event, client_ip) or not client.reusable():
                return  # error, "Connection: close", or HTTP/1.0 without keep-alive
            client.conn.start_next_cycle()

    async def _exchange(self, client: H11Stream, request: h11.Request, client_ip: str) -> bool:
        """Proxy one request/response. Returns True if it completed cleanly."""
        resolved = await self._resolve(client, request, client_ip)
        if resolved is None:
            return False
        state, outgoing, budget = resolved
        deadline = asyncio.get_running_loop().time() + budget
        if client.conn.they_are_waiting_for_100_continue:
            # The client holds its body until we say go. We have already accepted
            # the head (size limits passed), so tell it to send the body.
            await client.send(h11.InformationalResponse(status_code=100, headers=[]))
        retry_safe = request.method in _IDEMPOTENT and not _has_body(request)
        with state.track():
            return await self._via_pool(
                client, state, outgoing, deadline=deadline, retry_safe=retry_safe
            )

    async def _resolve(
        self, client: H11Stream, request: h11.Request, client_ip: str
    ) -> tuple[TargetState, h11.Request, float] | None:
        """Validate, route and pick a target; on failure answer the client and return None."""
        try:
            check_declared_length(request.headers, self._s.max_body_bytes)
            path = request_path(request.target)
        except BodyTooLargeError as exc:
            await self._reject(client, exc.status_code, str(exc))
            return None
        except BadTargetError as exc:
            await self._reject(client, 400, str(exc))
            return None

        config = self._config.current  # one snapshot for the whole request
        host = normalize_host(next((v for n, v in request.headers if n == b"host"), None))
        route = config.router.match(host, path)
        if route is None:
            await self._reject(client, 404, f"no route for host={host!r} path={path!r}")
            return None
        upstream = config.upstreams[route.upstream]
        key = (
            _hash_key(upstream.hash_key, request, client_ip, path)
            if upstream.balancer == "consistent_hash"
            else None
        )
        state = self._registry.pick(route.upstream, key)
        if state is None:
            await self._reject(client, 503, f"no healthy target for {route.upstream!r}")
            return None
        outgoing = h11.Request(
            method=request.method,
            target=route.rewrite(request.target),
            headers=upstream_request_headers(
                request.headers,
                client_ip=client_ip,
                proto="http",
                upstream_authority=state.target.authority,
                trust_forwarded=self._s.trust_forwarded,
            ),
        )
        budget = route.timeout or self._s.upstream_timeout
        if (asked_ms := client_deadline_ms(request.headers)) is not None:
            budget = min(budget, asked_ms / 1000)
        return state, outgoing, budget

    async def _via_pool(
        self,
        client: H11Stream,
        state: TargetState,
        outgoing: h11.Request,
        *,
        deadline: float,
        retry_safe: bool,
    ) -> bool:
        """Send through a pooled connection.

        A pooled connection can die while idle (the upstream closed it). If that
        is what failed, and the request is safe to send twice (idempotent, no
        body to replay), retry once on a brand-new connection.
        """
        loop = asyncio.get_running_loop()
        for attempt in (1, 2):
            try:
                async with asyncio.timeout_at(deadline):  # pool wait + connect share the budget
                    conn = await state.pool.acquire(fresh=attempt == 2)
            except PoolTimeoutError as exc:
                await self._reject(client, 503, str(exc))
                return False
            except (OSError, TimeoutError) as exc:
                if loop.time() >= deadline:
                    await self._reject(client, 504, "request deadline exceeded")
                    return False
                log.warning("upstream %s connect failed: %r", state.target, exc)
                await self._reject(client, 502, "upstream unavailable")
                return False
            reusable = False
            try:
                timed = h11.Request(
                    method=outgoing.method,
                    target=outgoing.target,
                    headers=with_deadline(list(outgoing.headers), deadline - loop.time()),
                )
                ok = await self._forward(
                    client,
                    conn.stream,
                    timed,
                    deadline=deadline,
                    retry_ok=retry_safe and conn.reused,
                )
                reusable = ok and conn.stream.reusable()
                return ok
            except _StaleConnectionError:
                log.info("reused connection to %s was stale; retrying", state.target)
            finally:
                state.pool.release(conn, reusable=reusable)
        return False  # unreachable: the second attempt never raises _StaleConnectionError

    async def _forward(
        self,
        client: H11Stream,
        upstream: H11Stream,
        outgoing: h11.Request,
        *,
        deadline: float,
        retry_ok: bool,
    ) -> bool:
        try:
            await self._send_request(client, upstream, outgoing)
            response = await self._read_response_head(upstream, deadline)
        except _UpstreamIOError as exc:
            if retry_ok:
                raise _StaleConnectionError from exc
            log.warning("rejecting: %s", exc)
            await self._reject(client, exc.status, str(exc))
            return False
        except _RejectError as exc:
            log.warning("rejecting: %s", exc)
            await self._reject(client, exc.status, str(exc))
            return False
        await client.send(
            h11.Response(
                status_code=response.status_code,
                headers=client_response_headers(response.headers),
                reason=response.reason,
            )
        )
        return await self._stream_response(client, upstream)

    async def _send_request(
        self, client: H11Stream, upstream: H11Stream, outgoing: h11.Request
    ) -> None:
        """Send the request head, then stream the body chunk by chunk."""
        await self._upstream_send(upstream, outgoing)
        counter = BodyCounter(self._s.max_body_bytes)
        # On a retry the client's (empty) body was already consumed.
        while client.conn.their_state is h11.SEND_BODY:
            try:
                event = await client.next_event(self._s.idle_timeout)
                if isinstance(event, h11.Data):
                    counter.add(len(event.data))
            except BodyTooLargeError as exc:
                raise _RejectError(exc.status_code, str(exc)) from None
            except h11.RemoteProtocolError as exc:
                raise _RejectError(exc.error_status_hint, str(exc)) from None
            except TimeoutError:
                raise _RejectError(408, "request body timeout") from None
            except OSError as exc:
                raise _RejectError(400, f"client read failed: {exc!r}") from None
            if isinstance(event, h11.Data):
                await self._upstream_send(upstream, h11.Data(data=event.data))
            elif not isinstance(event, h11.EndOfMessage):
                raise _RejectError(400, f"unexpected {event!r}")
        await self._upstream_send(upstream, h11.EndOfMessage())

    @staticmethod
    async def _upstream_send(upstream: H11Stream, event: h11.Event) -> None:
        try:
            await upstream.send(event)
        except (OSError, h11.LocalProtocolError) as exc:
            raise _UpstreamIOError(502, f"upstream write failed: {exc!r}") from None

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

    async def _read_response_head(self, upstream: H11Stream, deadline: float) -> h11.Response:
        try:
            async with asyncio.timeout_at(deadline):
                while True:
                    event = await upstream.next_event(None)
                    if isinstance(event, h11.Response):
                        return event
                    if not isinstance(event, h11.InformationalResponse):
                        raise _UpstreamIOError(502, f"unexpected {event!r}")
                    # Interim 1xx responses are not forwarded yet.
        except TimeoutError:
            raise _DeadlineError from None
        except (h11.RemoteProtocolError, OSError) as exc:
            raise _UpstreamIOError(502, f"bad upstream response: {exc!r}") from None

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
