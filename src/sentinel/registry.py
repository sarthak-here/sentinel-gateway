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
from sentinel.breaker import CircuitBreaker, Ticket
from sentinel.config import Settings
from sentinel.gateway_config import GatewayConfig
from sentinel.health import probe
from sentinel.pool import ConnectionPool
from sentinel.resilience import RetryBudget
from sentinel.routing import HealthSettings, Target, Upstream

log = logging.getLogger(__name__)

StateKey = tuple[str, Target]  # (upstream name, target)


@dataclass(eq=False)
class TargetState:
    target: Target
    pool: ConnectionPool
    # Counted from the moment a target is picked (not when a pooled connection is
    # acquired), so a burst of simultaneous picks already sees each other.
    in_flight: int = 0
    healthy: bool = True  # optimistic until active checks say otherwise
    breaker: CircuitBreaker | None = None
    _passes: int = 0
    _failures: int = 0

    def record(self, ok: bool, settings: HealthSettings) -> bool:
        """Count a probe result; return True if the target changed state.

        Thresholds avoid flapping: one slow probe does not eject a target, and
        one lucky probe does not re-admit a broken one.
        """
        if ok:
            self._passes, self._failures = self._passes + 1, 0
            if not self.healthy and self._passes >= settings.healthy_threshold:
                self.healthy = True
                return True
        else:
            self._passes, self._failures = 0, self._failures + 1
            if self.healthy and self._failures >= settings.unhealthy_threshold:
                self.healthy = False
                return True
        return False

    def available(self) -> bool:
        return self.healthy and (self.breaker is None or self.breaker.allows())

    def begin(self) -> Ticket:
        return self.breaker.begin() if self.breaker else Ticket(None)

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
    budget: RetryBudget
    active: int = 0  # requests in progress across all targets (for the bulkhead)


class UpstreamRegistry:
    def __init__(self, settings: Settings) -> None:
        self._s = settings
        self._states: dict[StateKey, TargetState] = {}
        self._upstreams: dict[str, _UpstreamRuntime] = {}
        self._closing: set[asyncio.Task[None]] = set()
        self._checks: dict[StateKey, asyncio.Task[None]] = {}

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
        for (name, _), state in self._states.items():
            settings = config.upstreams[name].circuit_breaker
            if settings is None:
                state.breaker = None
            elif state.breaker is None or state.breaker.settings != settings:
                state.breaker = CircuitBreaker(settings, name=f"{name}/{state.target}")
        self._restart_health_checks(config)
        previous = self._upstreams
        self._upstreams = {}
        for name, upstream in config.upstreams.items():
            old = previous.get(name)
            # Keep the balancer (and its position) if the upstream did not change.
            same = old is not None and old.upstream == upstream
            self._upstreams[name] = _UpstreamRuntime(
                upstream,
                [self._states[(name, t)] for t in upstream.targets],
                old.balancer
                if same and old
                else make_balancer(upstream.balancer, upstream.targets),
                old.budget if same and old else RetryBudget(upstream.retry_budget),
                # In-flight requests keep counting across a reload.
                old.active if old else 0,
            )

    def pick(
        self, upstream: str, key: bytes | None = None, avoid: frozenset[Target] = frozenset()
    ) -> TargetState | None:
        """Pick a healthy target whose circuit is not open. Retries pass the
        targets already tried in ``avoid``; they are only reused when nothing
        else is left."""
        runtime = self._upstreams.get(upstream)
        if runtime is None:  # removed by a reload after the request took its snapshot
            return None
        usable = [s for s in runtime.states if s.available()]
        fresh = [s for s in usable if s.target not in avoid]
        candidates = fresh or usable
        if not candidates:
            return None
        return runtime.balancer.pick(candidates, key)

    @contextmanager
    def bulkhead(self, upstream: str) -> Iterator[bool]:
        """Yield True if the request may proceed under the upstream's concurrency cap.

        Fail fast instead of queueing: a queue in front of a slow upstream just
        moves the pile-up into the gateway, holding client connections and memory
        that other upstreams' traffic needs.
        """
        runtime = self._upstreams.get(upstream)
        limit = runtime.upstream.max_concurrent_requests if runtime else None
        if runtime is None or limit is None:
            yield True
            return
        if runtime.active >= limit:
            yield False
            return
        runtime.active += 1
        try:
            yield True
        finally:
            # A reload may have replaced the runtime object; release on the current one.
            current = self._upstreams.get(upstream, runtime)
            current.active = max(0, current.active - 1)

    def retry_budget(self, upstream: str) -> RetryBudget | None:
        runtime = self._upstreams.get(upstream)
        return runtime.budget if runtime else None

    def state(self, upstream: str, target: Target) -> TargetState:
        return self._states[(upstream, target)]

    async def aclose(self) -> None:
        checks = list(self._checks.values())
        self._checks.clear()
        for task in checks:
            task.cancel()
        await asyncio.gather(*checks, return_exceptions=True)
        states = list(self._states.values())
        self._states.clear()
        self._upstreams.clear()
        await asyncio.gather(*(s.pool.aclose() for s in states), *self._closing)

    def _restart_health_checks(self, config: GatewayConfig) -> None:
        for task in self._checks.values():
            task.cancel()
        self._checks.clear()
        loop = asyncio.get_running_loop()
        for name, upstream in config.upstreams.items():
            for target in upstream.targets:
                state = self._states[(name, target)]
                if upstream.health is None:
                    state.healthy = True  # checks removed: nothing says it is down
                    continue
                self._checks[(name, target)] = loop.create_task(
                    self._check_loop(name, state, upstream.health)
                )

    @staticmethod
    async def _check_loop(name: str, state: TargetState, settings: HealthSettings) -> None:
        while True:
            ok = await probe(state.target, settings)
            if state.record(ok, settings):
                level = logging.INFO if state.healthy else logging.WARNING
                status = "healthy, back in rotation" if state.healthy else "unhealthy, ejected"
                log.log(level, "upstream %s target %s is %s", name, state.target, status)
            await asyncio.sleep(settings.interval)

    def _close_later(self, state: TargetState) -> None:
        log.info("closing pool for removed or changed target %s", state.target)
        task = asyncio.get_running_loop().create_task(state.pool.aclose())
        self._closing.add(task)
        task.add_done_callback(self._closing.discard)
