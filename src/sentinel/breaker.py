"""Circuit breaker per upstream target.

CLOSED: requests flow; consecutive failures are counted.
OPEN: after ``failure_threshold`` consecutive failures, the target gets no
    traffic for ``open_seconds``: requests fail fast (or go to other targets)
    instead of piling up on something that is down, giving it room to recover.
HALF_OPEN: after the cool-down, up to ``half_open_requests`` probe requests
    are let through. A probe success closes the circuit; a failure re-opens it.

Health checks find a target that is down; the breaker reacts to real traffic
failing, including problems health checks miss (one endpoint timing out).
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from enum import Enum

from sentinel.routing import BreakerSettings

log = logging.getLogger(__name__)


class State(Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreaker:
    def __init__(
        self,
        settings: BreakerSettings,
        name: str = "",
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.settings = settings
        self._name = name
        self._clock = clock
        self._state = State.CLOSED
        self._failures = 0
        self._opened_at = 0.0
        self._probes = 0  # probes in flight while half-open

    @property
    def state(self) -> State:
        if (
            self._state is State.OPEN
            and self._clock() - self._opened_at >= self.settings.open_seconds
        ):
            self._transition(State.HALF_OPEN)
        return self._state

    def allows(self) -> bool:
        """Can a new request go to this target right now? (does not reserve)"""
        state = self.state
        return state is State.CLOSED or (
            state is State.HALF_OPEN and self._probes < self.settings.half_open_requests
        )

    def begin(self) -> Ticket:
        probe = self.state is State.HALF_OPEN
        if probe:
            self._probes += 1
        return Ticket(self, probe)

    def _finish(self, ticket: Ticket, success: bool | None) -> None:
        if ticket.probe:
            self._probes = max(0, self._probes - 1)
        if success is None:  # neutral: e.g. the client's fault, or our own pool limit
            return
        state = self.state
        if state is State.HALF_OPEN:
            if not ticket.probe:
                return  # a request from before the circuit opened says nothing new
            if success:
                self._failures = 0
                self._transition(State.CLOSED)
            else:
                self._open()
        elif state is State.CLOSED:
            if success:
                self._failures = 0
            else:
                self._failures += 1
                if self._failures >= self.settings.failure_threshold:
                    self._open()
        # OPEN: late results from requests started earlier are ignored.

    def _open(self) -> None:
        self._opened_at = self._clock()
        self._transition(State.OPEN)

    def _transition(self, new: State) -> None:
        if new is not self._state:
            level = logging.WARNING if new is State.OPEN else logging.INFO
            log.log(level, "circuit %s: %s -> %s", self._name, self._state.value, new.value)
            self._state = new


class Ticket:
    """Outcome reporter for one attempt; the first report wins, default neutral."""

    __slots__ = ("_breaker", "_done", "probe")

    def __init__(self, breaker: CircuitBreaker | None, probe: bool = False) -> None:
        self._breaker = breaker
        self.probe = probe
        self._done = False

    def report(self, success: bool | None) -> None:
        if self._done:
            return
        self._done = True
        if self._breaker is not None:
            self._breaker._finish(self, success)

    def success(self) -> None:
        self.report(True)

    def failure(self) -> None:
        self.report(False)

    def neutral(self) -> None:
        self.report(None)

    def response(self, status: int) -> None:
        """An upstream answered: success unless the status counts as a failure."""
        failed = self._breaker is not None and status in self._breaker.settings.failure_statuses
        self.report(not failed)
