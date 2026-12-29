import asyncio
import socket
from collections import Counter
from collections.abc import Callable

import pytest

from sentinel.gateway_config import ConfigError, parse_config
from sentinel.health import probe
from sentinel.registry import TargetState
from sentinel.routing import HealthSettings, Target
from tests.fakes import FakeUpstream, Reply
from tests.test_balancing_e2e import cluster

FAST = {"interval": 0.05, "timeout": 0.5, "healthy_threshold": 2, "unhealthy_threshold": 2}


async def eventually(predicate: Callable[[], bool], within: float = 5.0) -> None:
    for _ in range(int(within / 0.02)):
        if predicate():
            return
        await asyncio.sleep(0.02)
    raise AssertionError("condition not reached in time")


# ---------------------------------------------------------------- probe


async def test_probe_passes_on_2xx_and_fails_on_5xx() -> None:
    async with FakeUpstream() as up:
        target = Target("127.0.0.1", up.port)
        up.routes["/healthz"] = lambda s: Reply(204)
        assert await probe(target, HealthSettings())
        up.routes["/healthz"] = lambda s: Reply(503)
        assert not await probe(target, HealthSettings())
        assert up.seen[-1].headers["user-agent"] == "sentinel-health"


async def test_probe_fails_when_target_is_down() -> None:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        dead = s.getsockname()[1]
    assert not await probe(Target("127.0.0.1", dead), HealthSettings(timeout=0.5))


async def test_probe_fails_on_timeout() -> None:
    async with FakeUpstream() as up:

        async def hang(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            await asyncio.sleep(5)

        up.raw["/healthz"] = hang
        assert not await probe(Target("127.0.0.1", up.port), HealthSettings(timeout=0.2))


# ---------------------------------------------------------------- thresholds


def test_thresholds_prevent_flapping() -> None:
    settings = HealthSettings(healthy_threshold=2, unhealthy_threshold=3)
    state = TargetState(Target("x", 1), pool=None)  # type: ignore[arg-type]
    assert not state.record(False, settings)
    assert not state.record(False, settings)
    assert not state.record(True, settings)  # a pass resets the failure streak
    assert [state.record(False, settings) for _ in range(3)] == [False, False, True]
    assert not state.healthy
    assert not state.record(True, settings)
    assert state.record(True, settings)
    assert state.healthy


# ---------------------------------------------------------------- through the proxy


async def test_unhealthy_target_is_ejected_and_readmitted() -> None:
    async with cluster(2, health_check=FAST) as (ups, client, proxy):
        healthy = {0: True, 1: True}
        for i, up in enumerate(ups):
            up.routes["/healthz"] = lambda s, i=i: Reply(200 if healthy[i] else 500)  # type: ignore[misc]

        def state(i: int) -> bool:
            return proxy.registry.state("app", Target("127.0.0.1", ups[i].port)).healthy

        healthy[1] = False
        await eventually(lambda: not state(1))
        bodies = Counter([(await client.get("/")).text for _ in range(6)])
        assert bodies == {"0": 6}  # all traffic avoids the ejected target

        healthy[1] = True
        await eventually(lambda: state(1))
        bodies = Counter([(await client.get("/")).text for _ in range(6)])
        assert bodies == {"0": 3, "1": 3}  # back in rotation


async def test_all_targets_unhealthy_gives_503() -> None:
    async with cluster(2, health_check=FAST) as (ups, client, proxy):
        for up in ups:
            up.routes["/healthz"] = lambda s: Reply(500)
        await eventually(
            lambda: (
                not any(
                    proxy.registry.state("app", Target("127.0.0.1", u.port)).healthy for u in ups
                )
            )
        )
        resp = await client.get("/")
        assert resp.status_code == 503


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        ({"path": "healthz"}, "path: must start with '/'"),
        ({"interval": 0}, "interval: must be a number"),
        ({"healthy_threshold": 0}, "healthy_threshold: must be an integer"),
        ({"bogus": 1}, "unknown key"),
    ],
)
def test_health_config_validation(spec: dict[str, object], message: str) -> None:
    raw = {
        "upstreams": {"a": {"targets": ["127.0.0.1:1"], "health_check": spec}},
        "routes": [{"upstream": "a"}],
    }
    with pytest.raises(ConfigError, match=message):
        parse_config(raw)


def test_health_check_with_no_options_uses_defaults() -> None:
    raw = {
        "upstreams": {"a": {"targets": ["127.0.0.1:1"], "health_check": None}},
        "routes": [{"upstream": "a"}],
    }
    assert parse_config(raw).upstreams["a"].health == HealthSettings()
