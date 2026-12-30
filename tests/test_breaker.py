import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx

from sentinel.breaker import CircuitBreaker, State
from sentinel.config import Settings
from sentinel.gateway_config import ConfigHolder, parse_config
from sentinel.http.proxy import HttpProxy
from sentinel.routing import BreakerSettings
from sentinel.server import Server
from tests.fakes import FakeUpstream, Reply


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def breaker(clock: Clock, **settings: Any) -> CircuitBreaker:
    defaults: dict[str, Any] = {"failure_threshold": 3, "open_seconds": 10}
    return CircuitBreaker(BreakerSettings(**(defaults | settings)), clock=clock)


def state_of(b: CircuitBreaker) -> State:
    """Read the state through a call so the type checker does not pin it after an assert
    (the property changes with time and with reported outcomes)."""
    return b.state


def fail(b: CircuitBreaker, n: int = 1) -> None:
    for _ in range(n):
        b.begin().failure()


# ---------------------------------------------------------------- state machine


def test_opens_after_consecutive_failures_only() -> None:
    b = breaker(Clock())
    fail(b, 2)
    b.begin().success()  # resets the streak
    fail(b, 2)
    assert state_of(b) is State.CLOSED
    fail(b)
    assert state_of(b) is State.OPEN
    assert not b.allows()


def test_half_open_after_cool_down_allows_limited_probes() -> None:
    clock = Clock()
    b = breaker(clock, half_open_requests=1)
    fail(b, 3)
    clock.now = 9.9
    assert state_of(b) is State.OPEN
    clock.now = 10.0
    assert state_of(b) is State.HALF_OPEN
    assert b.allows()
    probe = b.begin()
    assert not b.allows()  # the single probe slot is taken
    probe.success()
    assert state_of(b) is State.CLOSED


def test_failed_probe_reopens_for_another_cool_down() -> None:
    clock = Clock()
    b = breaker(clock)
    fail(b, 3)
    clock.now = 10
    b.begin().failure()
    assert state_of(b) is State.OPEN
    clock.now = 19
    assert state_of(b) is State.OPEN
    clock.now = 20
    assert state_of(b) is State.HALF_OPEN


def test_late_result_from_before_opening_does_not_close_the_circuit() -> None:
    clock = Clock()
    b = breaker(clock)
    slow = b.begin()  # started while closed
    fail(b, 3)
    clock.now = 10  # half-open now
    slow.success()  # finishes late: must not count as a probe
    assert state_of(b) is State.HALF_OPEN


def test_neutral_outcome_frees_the_probe_slot_without_deciding() -> None:
    clock = Clock()
    b = breaker(clock)
    fail(b, 3)
    clock.now = 10
    b.begin().neutral()  # e.g. the client sent a bad request
    assert state_of(b) is State.HALF_OPEN
    assert b.allows()


def test_first_report_wins() -> None:
    b = breaker(Clock(), failure_threshold=1)
    ticket = b.begin()
    ticket.success()
    ticket.failure()  # ignored
    assert state_of(b) is State.CLOSED


# ---------------------------------------------------------------- through the proxy


@asynccontextmanager
async def gateway(*ups: FakeUpstream, **breaker_opts: Any) -> AsyncIterator[httpx.AsyncClient]:
    raw = {
        "upstreams": {
            "app": {
                "targets": [f"127.0.0.1:{u.port}" for u in ups],
                "circuit_breaker": breaker_opts,
            }
        },
        "routes": [{"path_prefix": "/", "upstream": "app"}],
    }
    server = Server(HttpProxy(Settings(), ConfigHolder(parse_config(raw))))
    await server.start()
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{server.port}") as client:
            yield client
    finally:
        await server.shutdown()


async def test_open_circuit_fails_fast_then_recovers_through_a_probe() -> None:
    async with FakeUpstream() as up:
        up.routes["/"] = lambda s: Reply(503)
        async with gateway(up, failure_threshold=3, open_seconds=0.3) as client:
            for _ in range(3):
                assert (await client.get("/")).status_code == 503
            resp = await client.get("/")  # circuit open: answered by the gateway
            assert resp.status_code == 503
            assert len(up.seen) == 3  # the struggling upstream was left alone

            up.routes["/"] = lambda s: Reply(200, body=b"recovered")
            await asyncio.sleep(0.35)
            assert (await client.get("/")).text == "recovered"  # the probe
            assert (await client.get("/")).text == "recovered"  # closed again


async def test_open_circuit_on_one_target_sends_traffic_to_the_others() -> None:
    async with FakeUpstream() as bad, FakeUpstream() as good:
        bad.routes["/"] = lambda s: Reply(502)
        good.routes["/"] = lambda s: Reply(200, body=b"good")
        async with gateway(bad, good, failure_threshold=2, open_seconds=30) as client:
            for _ in range(4):  # round-robin: bad gets 2 of these, then opens
                await client.get("/")
            bodies = [(await client.get("/")).text for _ in range(6)]
            assert bodies == ["good"] * 6
            assert len(bad.seen) == 2
