"""Load-balancing strategies: choose one target out of the available ones."""

from __future__ import annotations

import bisect
import hashlib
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


def ring_hash(data: bytes) -> int:
    return int.from_bytes(hashlib.blake2b(data, digest_size=8).digest(), "big")


class ConsistentHash:
    """Sticky routing: the same key (client IP, user id header, path) keeps going
    to the same target, e.g. to reuse a per-user cache on that target.

    A naive ``hash(key) % n`` remaps almost every key when n changes. On a hash
    ring each target owns many points (virtual nodes, for an even spread), a key
    goes to the next point clockwise, and adding or removing one target only
    moves the keys that target owns, about 1/n of them.

    The ring holds *all* configured targets. Unavailable ones are skipped by
    walking clockwise, so a target that goes down only sheds its own keys and
    gets them back when it recovers. Requests without a key fall back to
    round-robin.
    """

    # 256 points per target: measured worst-case load deviation ~10% for 2-8
    # targets (160 gave ~18%, 512 gave ~9% at twice the ring build time).
    VNODES = 256

    def __init__(self, targets: Sequence[Target], vnodes: int = VNODES) -> None:
        ring = sorted(
            ((ring_hash(f"{t.authority}#{i}".encode()), t) for t in targets for i in range(vnodes)),
            key=lambda point: point[0],
        )
        self._points = [h for h, _ in ring]
        self._owners = [t for _, t in ring]
        self._fallback = RoundRobin()

    def pick[C: Candidate](self, candidates: Sequence[C], key: bytes | None) -> C:
        if key is None or not self._points:
            return self._fallback.pick(candidates)
        available = {c.target: c for c in candidates}
        n = len(self._points)
        start = bisect.bisect(self._points, ring_hash(key))
        for i in range(n):
            chosen = available.get(self._owners[(start + i) % n])
            if chosen is not None:
                return chosen
        return self._fallback.pick(candidates)


BALANCERS: dict[str, Callable[[Sequence[Target]], Balancer]] = {
    "round_robin": lambda targets: RoundRobin(),
    "least_connections": lambda targets: LeastConnections(),
    "consistent_hash": ConsistentHash,
}


def make_balancer(name: str, targets: Sequence[Target]) -> Balancer:
    return BALANCERS[name](targets)
