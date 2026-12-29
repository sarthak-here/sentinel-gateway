"""Runtime state for upstream targets (pools, and later balancers and health).

Config is immutable and swapped on reload; runtime state is not, so it lives
here and is reconciled with each new config: targets that stay keep their
pool (and warm connections), removed ones are closed, new ones are created.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass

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

    @property
    def in_flight(self) -> int:
        return self.pool.active


class UpstreamRegistry:
    def __init__(self, settings: Settings) -> None:
        self._s = settings
        self._states: dict[StateKey, TargetState] = {}
        self._upstreams: dict[str, tuple[Upstream, list[TargetState]]] = {}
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
        self._upstreams = {
            name: (upstream, [self._states[(name, t)] for t in upstream.targets])
            for name, upstream in config.upstreams.items()
        }

    def pick(self, upstream: str) -> TargetState | None:
        entry = self._upstreams.get(upstream)
        if entry is None:  # removed by a reload after the request took its snapshot
            return None
        return entry[1][0]  # load balancing comes later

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
