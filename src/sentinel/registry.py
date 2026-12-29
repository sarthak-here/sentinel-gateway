"""Runtime state for upstream targets (pools, and later balancers and health).

Config is immutable and swapped on reload; runtime state is not, so it lives
here and is reconciled with each new config: targets that stay keep their
pool (and warm connections), removed ones are closed, new ones are created.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from sentinel.balancer import Balancer, make_balancer
from sentinel.config import Settings
from sentinel.gateway_config import GatewayConfig
from sentinel.pool import ConnectionPool
from sentinel.routing import Target, Upstream

log = logging.getLogger(__name__)

StateKey = tuple[str, Target]  # (upstream name, target)


@dataclass(eq=False)
class TargetState:
    target: Target
    pool: ConnectionPool
    # Counted from the moment a target is picked (not when a pooled connection is
    # acquired), so a burst of simultaneous picks already sees each other.
    in_flight: int = 0

    @contextmanager
    def track(self) -> Iterator[None]:
        self.in_flight += 1
        try:
            yield
        finally:
            self.in_flight -= 1


@dataclass(eq=False)
class _UpstreamRuntime:
    upstream: Upstream
    states: list[TargetState]
    balancer: Balancer


class UpstreamRegistry:
    def __init__(self, settings: Settings) -> None:
        self._s = settings
        self._states: dict[StateKey, TargetState] = {}
        self._upstreams: dict[str, _UpstreamRuntime] = {}
        self._closing: set[asyncio.Task[None]] = set()

    def sync(self, config: GatewayConfig) -> None:
        wanted = {
            (name, target): upstream
            for name, upstream in config.upstreams.items()
            for target in upstream.targets
        }
        for key, state in list(self._states.items()):
            upstream = wanted.get(key)
            if upstream is None or upstream.pool != state.pool.settings:
                del self._states[key]
                self._close_later(state)
        for key, upstream in wanted.items():
            if key not in self._states:
                self._states[key] = TargetState(
                    key[1],
                    ConnectionPool(
                        key[1],
                        upstream.pool,
                        connect_timeout=self._s.connect_timeout,
                        max_header_bytes=self._s.max_header_bytes,
                    ),
                )
        previous = self._upstreams
        self._upstreams = {}
        for name, upstream in config.upstreams.items():
            old = previous.get(name)
            # Keep the balancer (and its position) if the upstream did not change.
            balancer = old.balancer if old and old.upstream == upstream else None
            self._upstreams[name] = _UpstreamRuntime(
                upstream,
                [self._states[(name, t)] for t in upstream.targets],
                balancer or make_balancer(upstream.balancer, upstream.targets),
            )

    def pick(self, upstream: str, key: bytes | None = None) -> TargetState | None:
        runtime = self._upstreams.get(upstream)
        if runtime is None:  # removed by a reload after the request took its snapshot
            return None
        return runtime.balancer.pick(runtime.states, key)

    def state(self, upstream: str, target: Target) -> TargetState:
        return self._states[(upstream, target)]

    async def aclose(self) -> None:
        states = list(self._states.values())
        self._states.clear()
        self._upstreams.clear()
        await asyncio.gather(*(s.pool.aclose() for s in states), *self._closing)

    def _close_later(self, state: TargetState) -> None:
        log.info("closing pool for removed or changed target %s", state.target)
        task = asyncio.get_running_loop().create_task(state.pool.aclose())
        self._closing.add(task)
        task.add_done_callback(self._closing.discard)
