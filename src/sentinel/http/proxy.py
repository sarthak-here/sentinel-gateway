"""HTTP/1.1 reverse proxy: one h11 connection facing the client, one facing the upstream."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Iterable
from dataclasses import dataclass
from http import HTTPStatus

import h11

from sentinel.access import parse_ip, policy_ip
from sentinel.auth import AuthError, AuthRegistry, Identity, with_identity
from sentinel.breaker import Ticket
from sentinel.config import Settings
from sentinel.gateway_config import ConfigHolder, GatewayConfig
from sentinel.http.cors import actual_request, is_preflight, preflight, replace_cors_headers
from sentinel.http.framing import AmbiguousFramingError, check_framing
from sentinel.http.headers import (
    client_deadline_ms,
    client_response_headers,
    upstream_request_headers,
    with_deadline,
)
from sentinel.http.limits import BodyCounter, BodyTooLargeError, check_declared_length
from sentinel.http.security import secure_response_headers
from sentinel.http.stream import H11Stream
from sentinel.pool import PoolTimeoutError
from sentinel.ratelimit import LimiterUnavailableError, RateLimiter
from sentinel.registry import TargetState, UpstreamRegistry
from sentinel.resilience import backoff_delay
from sentinel.routing import (
    BadTargetError,
    CorsPolicy,
    Route,
    Target,
    normalize_host,
    request_path,
)
from sentinel.waf import inspect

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


@dataclass(frozen=True, slots=True)
class _Retry:
    """An attempt failed before anything reached the client; another try may follow."""

    status: int  # what the client gets if no further try happens
    detail: str


@dataclass(frozen=True, slots=True)
class _Plan:
    request: h11.Request
    client_ip: str
    route: Route
    key: bytes | None  # consistent-hash key
    budget: float  # seconds until the deadline
    retry_safe: bool  # idempotent and bodyless: may be sent more than once
    identity: Identity | None = None  # set when the route requires auth
    cors: list[tuple[bytes, bytes]] | None = None  # None: route has no CORS policy
    extra_headers: tuple[tuple[bytes, bytes], ...] = ()  # e.g. X-RateLimit-* for the client
    security_headers: bool = True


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
        self._background: set[asyncio.Task[None]] = set()
        self._connections_per_ip: dict[str, int] = {}
        self._registry = UpstreamRegistry(settings)
        self._registry.sync(self._config.current)
        self._config.subscribe(self._registry.sync)
        self._auth = AuthRegistry()
        self._auth.sync(self._config.current.auth)
        self._config.subscribe(lambda config: self._auth.sync(config.auth))
        self._limiter = RateLimiter(self._config.current.redis)
        self._config.subscribe(self._on_config)

    def _on_config(self, config: GatewayConfig) -> None:
        for old in self._limiter.configure(config.redis):
            task = asyncio.get_running_loop().create_task(old.aclose())
            self._background.add(task)
            task.add_done_callback(self._background.discard)

    @property
    def registry(self) -> UpstreamRegistry:
        return self._registry

    async def aclose(self) -> None:
        """Close pooled upstream connections (called by Server on shutdown)."""
        await self._registry.aclose()
        await self._limiter.aclose()

    async def __call__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        client_ip = str(peer[0]) if peer else "unknown"
        cap = self._s.max_connections_per_ip
        open_now = self._connections_per_ip.get(client_ip, 0)
        if cap and open_now >= cap:
            # Refused before reading anything: answering would cost what we are
            # protecting. One IP must not hold every slot (slowloris, or a leak).
            log.warning("closing connection from %s: %d already open", client_ip, open_now)
            writer.close()
            return
        self._connections_per_ip[client_ip] = open_now + 1
        try:
            await self._serve(reader, writer, client_ip)
        finally:
            left = self._connections_per_ip[client_ip] - 1
            if left:
                self._connections_per_ip[client_ip] = left
            else:
                del self._connections_per_ip[client_ip]  # no unbounded growth

    async def _serve(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, client_ip: str
    ) -> None:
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
                event = await client.next_event(s.keepalive_timeout, head_timeout=s.header_timeout)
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
        plan = await self._resolve(client, request, client_ip)
        if isinstance(plan, bool):  # already answered (error, or a CORS preflight)
            return plan
        if client.conn.they_are_waiting_for_100_continue:
            # The client holds its body until we say go. We have already accepted
            # the head (size limits passed), so tell it to send the body.
            await client.send(h11.InformationalResponse(status_code=100, headers=[]))

        with self._registry.bulkhead(plan.route.upstream) as admitted:
            if not admitted:
                await self._reject(
                    client, 503, f"{plan.route.upstream!r} is at its concurrency limit"
                )
                return False
            return await self._run(client, plan)

    async def _run(self, client: H11Stream, plan: _Plan) -> bool:
        """Attempt loop: try, and on a retryable failure back off and try another target."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + plan.budget
        policy = plan.route.retries
        budget = self._registry.retry_budget(plan.route.upstream)
        if budget is not None:
            budget.on_request()

        tried: set[Target] = set()
        last: _Retry | None = None
        for attempt in range(1 + policy.attempts):
            if attempt:
                delay = backoff_delay(attempt, policy)
                if loop.time() + delay >= deadline or budget is None or not budget.spend():
                    break
                await asyncio.sleep(delay)
            state = self._registry.pick(plan.route.upstream, plan.key, frozenset(tried))
            if state is None:
                if last is None:
                    await self._reject(
                        client, 503, f"no available target for {plan.route.upstream!r}"
                    )
                    return False
                break
            tried.add(state.target)
            may_retry = (
                plan.retry_safe
                and attempt < policy.attempts
                and budget is not None
                and budget.can_retry()
            )
            with state.track():
                outcome = await self._attempt(client, plan, state, deadline, may_retry=may_retry)
            if not isinstance(outcome, _Retry):
                return outcome
            log.info("attempt %d to %s failed: %s", attempt + 1, state.target, outcome.detail)
            last = outcome
        assert last is not None
        await self._reject(client, last.status, last.detail)
        return False

    async def _resolve(
        self, client: H11Stream, request: h11.Request, client_ip: str
    ) -> _Plan | bool:
        """Validate and route. If the gateway answers the request itself (an error or
        a CORS preflight), return whether the connection may be reused."""
        client.error_headers = []
        config = self._config.current  # one snapshot for the whole request
        # The address IP rules and IP rate limits apply to (the peer, or behind a
        # trusted proxy the address it reported). X-Forwarded-For still gets the peer.
        rule_ip = policy_ip(client_ip, request.headers, self._s.trust_forwarded)
        matched = await self._match(client, request, config, rule_ip)
        if matched is None:
            return False
        route, path = matched
        cors = None
        if route.cors is not None:
            if is_preflight(request.method, request.headers):
                # Answered here, before auth: browsers never send credentials on
                # a preflight, so requiring them would break every CORS call.
                return await self._preflight(client, route.cors, request)
            cors = actual_request(route.cors, request.headers)
            client.error_headers = cors
        by_subject = route.rate_limit is not None and route.rate_limit.key == "subject"
        limited = [] if by_subject else await self._rate_limit(client, route, request, rule_ip)
        if limited is None:
            return False
        upstream = config.upstreams[route.upstream]
        key = (
            _hash_key(upstream.hash_key, request, client_ip, path)
            if upstream.balancer == "consistent_hash"
            else None
        )
        identity = None
        if route.auth is not None:
            # Before "100 Continue": an unauthenticated client never uploads its body.
            try:
                identity = await self._auth.get(route.auth).authenticate(request.headers)
            except AuthError as exc:
                await self._reject(client, exc.status, str(exc), headers=exc.headers())
                return False
        if by_subject:  # per tenant: needs the verified identity, so after auth
            assert identity is not None
            limited = await self._rate_limit(client, route, request, identity.subject)
            if limited is None:
                return False
        budget = route.timeout or self._s.upstream_timeout
        if (asked_ms := client_deadline_ms(request.headers)) is not None:
            budget = min(budget, asked_ms / 1000)
        return _Plan(
            request=request,
            client_ip=client_ip,
            route=route,
            key=key,
            budget=budget,
            retry_safe=request.method in _IDEMPOTENT and not _has_body(request),
            identity=identity,
            cors=cors,
            extra_headers=tuple(limited),
            security_headers=config.security_headers,
        )

    async def _match(
        self, client: H11Stream, request: h11.Request, config: GatewayConfig, rule_ip: str
    ) -> tuple[Route, str] | None:
        """Validate the request head, apply the filters and find the route.
        On failure answer the client and return None."""
        try:
            return self._screen(request, config, rule_ip)
        except _RejectError as exc:
            await self._reject(client, exc.status, str(exc))
            return None

    def _screen(
        self, request: h11.Request, config: GatewayConfig, rule_ip: str
    ) -> tuple[Route, str]:
        """Checks in order, cheapest and least specific first; raises _RejectError."""
        try:
            check_framing(request)
            check_declared_length(request.headers, self._s.max_body_bytes)
            path = request_path(request.target)
        except (AmbiguousFramingError, BodyTooLargeError) as exc:
            raise _RejectError(exc.status_code, str(exc)) from None
        except BadTargetError as exc:
            raise _RejectError(400, str(exc)) from None
        address = parse_ip(rule_ip)
        if config.access is not None and not config.access.permits(address):
            raise _RejectError(403, f"{rule_ip} denied by global access rules")
        if config.waf is not None:
            verdict = inspect(config.waf, request.target, request.headers)
            if verdict.status:
                raise _RejectError(verdict.status, f"{verdict.detail} from {rule_ip}")
        host = normalize_host(next((v for n, v in request.headers if n == b"host"), None))
        route = config.router.match(host, path)
        if route is None:
            raise _RejectError(404, f"no route for host={host!r} path={path!r}")
        if route.access is not None and not route.access.permits(address):
            raise _RejectError(403, f"{rule_ip} denied for route {route.label}")
        return route, path

    async def _rate_limit(
        self, client: H11Stream, route: Route, request: h11.Request, fallback: str
    ) -> list[tuple[bytes, bytes]] | None:
        """Headers to add to the response, or None if the request was rejected.

        ``fallback`` is the key value unless the policy keys on a header: the
        client IP, or the verified subject for per-tenant limits. IP and header
        limits run before auth, so a flood of bad credentials is limited too
        instead of costing a signature check each.
        """
        policy = route.rate_limit
        if policy is None:
            return []
        value = fallback.encode()
        if policy.key.startswith("header:"):
            name = policy.key[7:].lower().encode()
            # No header: fall back to the IP, so omitting it is no way around the limit.
            value = next((v for n, v in request.headers if n == name), None) or value
        try:
            decision = await self._limiter.check(policy, route.label, value)
        except LimiterUnavailableError as exc:
            await self._reject(client, 503, f"rate limiter unavailable: {exc}")
            return None
        if decision is None:
            return []
        headers = decision.headers()
        if not decision.allowed:
            await self._reject(client, 429, f"rate limit for {route.label}", headers=headers)
            return None
        client.error_headers = [*client.error_headers, *headers]
        return headers

    async def _preflight(self, client: H11Stream, policy: CorsPolicy, request: h11.Request) -> bool:
        if _has_body(request):
            await self._reject(client, 400, "CORS preflight must not have a body")
            return False
        try:
            await client.next_event(self._s.idle_timeout)  # EndOfMessage
        except (h11.RemoteProtocolError, TimeoutError, OSError):
            return False
        decision = preflight(policy, request.headers)
        if not decision.allowed:
            log.info("CORS preflight refused for origin %r", dict(request.headers).get(b"origin"))
        await client.send(
            h11.Response(status_code=204 if decision.allowed else 403, headers=decision.headers),
            h11.EndOfMessage(),
        )
        return True

    def _outgoing(self, plan: _Plan, state: TargetState, remaining: float) -> h11.Request:
        headers = upstream_request_headers(
            plan.request.headers,
            client_ip=plan.client_ip,
            proto="http",
            upstream_authority=state.target.authority,
            trust_forwarded=self._s.trust_forwarded,
        )
        return h11.Request(
            method=plan.request.method,
            target=plan.route.rewrite(plan.request.target),
            headers=with_deadline(with_identity(headers, plan.identity), remaining),
        )

    async def _attempt(
        self,
        client: H11Stream,
        plan: _Plan,
        state: TargetState,
        deadline: float,
        *,
        may_retry: bool,
    ) -> bool | _Retry:
        """One try against one target. Returns True/False when the request is
        finished (answered or aborted), or _Retry when nothing has been sent to
        the client yet and another try is allowed.

        A pooled connection can die while idle (the upstream closed it). That
        case is retried once on a fresh connection to the same target, without
        counting as a retry, when the request is safe to send twice.
        """
        ticket = state.begin()  # reports this attempt's outcome to the circuit breaker
        try:
            return await self._attempt_with(
                client, plan, state, deadline, ticket=ticket, may_retry=may_retry
            )
        finally:
            ticket.neutral()  # no-op if an outcome was already reported

    async def _attempt_with(
        self,
        client: H11Stream,
        plan: _Plan,
        state: TargetState,
        deadline: float,
        *,
        ticket: Ticket,
        may_retry: bool,
    ) -> bool | _Retry:
        loop = asyncio.get_running_loop()
        per_try = plan.route.retries.per_try_timeout
        try_deadline = min(deadline, loop.time() + per_try) if per_try else deadline
        for fresh in (False, True):
            try:
                async with asyncio.timeout_at(try_deadline):  # pool wait + connect
                    conn = await state.pool.acquire(fresh=fresh)
            except PoolTimeoutError as exc:  # our own limit, not the target's fault
                return await self._fail(client, 503, str(exc), may_retry)
            except (OSError, TimeoutError) as exc:
                ticket.failure()
                if loop.time() >= deadline:
                    return await self._fail(client, 504, "request deadline exceeded", False)
                if loop.time() >= try_deadline:
                    return await self._fail(client, 504, "per-try timeout", may_retry)
                return await self._fail(client, 502, f"connect failed: {exc!r}", may_retry)
            reusable = False
            try:
                outcome = await self._forward(
                    client,
                    conn.stream,
                    self._outgoing(plan, state, deadline - loop.time()),
                    plan,
                    ticket,
                    try_deadline=try_deadline,
                    deadline=deadline,
                    stale_ok=plan.retry_safe and conn.reused and not fresh,
                    may_retry=may_retry,
                )
                reusable = outcome is True and conn.stream.reusable()
                return outcome
            except _StaleConnectionError:
                log.info("reused connection to %s was stale; retrying", state.target)
            finally:
                state.pool.release(conn, reusable=reusable)
        raise AssertionError("unreachable: a fresh connection never raises _StaleConnectionError")

    async def _forward(
        self,
        client: H11Stream,
        upstream: H11Stream,
        outgoing: h11.Request,
        plan: _Plan,
        ticket: Ticket,
        *,
        try_deadline: float,
        deadline: float,
        stale_ok: bool,
        may_retry: bool,
    ) -> bool | _Retry:
        try:
            await self._send_request(client, upstream, outgoing)
            response = await self._read_response_head(upstream, try_deadline)
        except _UpstreamIOError as exc:
            if stale_ok:  # an idle connection went stale; says nothing about the target
                raise _StaleConnectionError from exc
            ticket.failure()
            return await self._fail(client, exc.status, str(exc), may_retry)
        except _DeadlineError:
            ticket.failure()
            if asyncio.get_running_loop().time() >= deadline:
                return await self._fail(client, 504, "request deadline exceeded", False)
            return await self._fail(client, 504, "per-try timeout", may_retry)
        except _RejectError as exc:  # client-side problem (400/408/413): never retried
            return await self._fail(client, exc.status, str(exc), False)
        ticket.response(response.status_code)
        if may_retry and response.status_code in plan.route.retries.on_status:
            return _Retry(response.status_code, f"upstream answered {response.status_code}")
        await client.send(
            h11.Response(
                status_code=response.status_code,
                headers=self._response_headers(response.headers, plan),
                reason=response.reason,
            )
        )
        return await self._stream_response(client, upstream)

    @staticmethod
    def _response_headers(
        headers: Iterable[tuple[bytes, bytes]], plan: _Plan
    ) -> list[tuple[bytes, bytes]]:
        """Response head for the client: hop-by-hop removed, then edge policies."""
        out = client_response_headers(headers)
        if plan.cors is not None:
            out = replace_cors_headers(out, plan.cors)
        if plan.security_headers:
            out = secure_response_headers(out)
        out.extend(plan.extra_headers)
        return out

    async def _fail(
        self, client: H11Stream, status: int, detail: str, may_retry: bool
    ) -> bool | _Retry:
        if may_retry:
            return _Retry(status, detail)
        log.warning("rejecting: %s", detail)
        await self._reject(client, status, detail)
        return False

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

    async def _reject(
        self,
        client: H11Stream,
        status: int,
        detail: str,
        *,
        headers: list[tuple[bytes, bytes]] | None = None,
    ) -> None:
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
                        *(headers or ()),
                        *client.error_headers,
                    ],
                ),
                h11.Data(data=body),
                h11.EndOfMessage(),
            )
        if client.conn.their_state not in (h11.DONE, h11.CLOSED, h11.MUST_CLOSE):
            # The client may still be sending a body we will never read.
            await client.lingering_close()
