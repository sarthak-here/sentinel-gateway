"""Load-balancing strategies: choose one target out of the available ones."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Protocol

from sentinel.routing import Target


class Candidate(Protocol):
    @property
    def target(self) -> Target: ...

    @property
    def in_flight(self) -> int: ...


class Balancer(Protocol):
    def pick[C: Candidate](self, candidates: Sequence[C], key: bytes | None) -> C:
        """``candidates`` is non-empty. ``key`` is the request's hash key, if any."""
        ...


class RoundRobin:
    """Each target in turn. Even spread when requests cost about the same."""

    def __init__(self) -> None:
        self._next = 0

    def pick[C: Candidate](self, candidates: Sequence[C], key: bytes | None = None) -> C:
        chosen = candidates[self._next % len(candidates)]
        self._next += 1
        return chosen


class LeastConnections:
    """Target with the fewest in-flight requests. Adapts when some requests are
    slow or some targets are weaker. The starting point rotates so that ties
    (e.g. everything idle) spread out instead of all landing on the first target."""

    def __init__(self) -> None:
        self._offset = 0

    def pick[C: Candidate](self, candidates: Sequence[C], key: bytes | None = None) -> C:
        n = len(candidates)
        start = self._offset % n
        self._offset += 1
        best = candidates[start]
        for i in range(1, n):
            candidate = candidates[(start + i) % n]
            if candidate.in_flight < best.in_flight:
                best = candidate
        return best


BALANCERS: dict[str, Callable[[], Balancer]] = {
    "round_robin": RoundRobin,
    "least_connections": LeastConnections,
}


def make_balancer(name: str) -> Balancer:
    return BALANCERS[name]()
