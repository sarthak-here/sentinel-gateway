"""Distribution properties of the load balancers."""

from collections import Counter
from dataclasses import dataclass

from sentinel.balancer import ConsistentHash, LeastConnections, RoundRobin, ring_hash
from sentinel.routing import Target


@dataclass
class Cand:
    target: Target
    in_flight: int = 0


def cands(n: int) -> list[Cand]:
    return [Cand(Target("10.0.0.1", 8000 + i)) for i in range(n)]


KEYS = [f"user-{i}".encode() for i in range(20_000)]


def owners(ch: ConsistentHash, candidates: list[Cand]) -> dict[bytes, Target]:
    return {k: ch.pick(candidates, k).target for k in KEYS}


# ---------------------------------------------------------------- round robin


def test_round_robin_is_exactly_even() -> None:
    cs = cands(3)
    rr = RoundRobin()
    counts = Counter(rr.pick(cs).target.port for _ in range(300))
    assert set(counts.values()) == {100}


# ---------------------------------------------------------------- least connections


def test_least_connections_picks_the_least_loaded() -> None:
    cs = cands(3)
    cs[0].in_flight, cs[1].in_flight, cs[2].in_flight = 5, 1, 3
    lc = LeastConnections()
    assert {lc.pick(cs).target.port for _ in range(10)} == {8001}


def test_least_connections_spreads_ties() -> None:
    cs = cands(4)  # all idle
    lc = LeastConnections()
    counts = Counter(lc.pick(cs).target.port for _ in range(400))
    assert set(counts.values()) == {100}


def test_least_connections_balances_a_burst() -> None:
    cs = cands(3)
    lc = LeastConnections()
    for _ in range(30):  # requests that stay in flight
        lc.pick(cs).in_flight += 1
    assert [c.in_flight for c in cs] == [10, 10, 10]


# ---------------------------------------------------------------- consistent hash


def test_same_key_always_maps_to_same_target() -> None:
    cs = cands(5)
    ch = ConsistentHash([c.target for c in cs])
    assert all(ch.pick(cs, k).target == ch.pick(cs, k).target for k in KEYS[:500])


def test_keys_spread_evenly_with_virtual_nodes() -> None:
    cs = cands(4)
    counts = Counter(owners(ConsistentHash([c.target for c in cs]), cs).values())
    mean = len(KEYS) / 4
    assert all(abs(n - mean) / mean < 0.12 for n in counts.values()), counts


def test_removing_a_target_only_moves_its_own_keys() -> None:
    cs = cands(5)
    ch = ConsistentHash([c.target for c in cs])
    before = owners(ch, cs)
    gone = cs[2].target
    after = owners(ch, [c for c in cs if c.target != gone])  # e.g. ejected by health checks
    moved = {k for k in KEYS if before[k] != after[k]}
    assert moved == {k for k in KEYS if before[k] == gone}  # nobody else moved
    assert owners(ch, cs) == before  # and it gets exactly its keys back on recovery


def test_adding_a_target_moves_about_one_in_n_keys() -> None:
    four, five = cands(4), cands(5)
    before = owners(ConsistentHash([c.target for c in four]), four)
    after = owners(ConsistentHash([c.target for c in five]), five)
    moved = sum(before[k] != after[k] for k in KEYS) / len(KEYS)
    assert 0.12 < moved < 0.28  # ideal is 1/5 = 0.20
    assert all(after[k] == five[4].target for k in KEYS if before[k] != after[k])


def test_naive_modulo_hashing_moves_most_keys() -> None:
    """Why the ring exists: hash % n remaps ~80% of keys going from 4 to 5 targets."""
    moved = sum(ring_hash(k) % 4 != ring_hash(k) % 5 for k in KEYS) / len(KEYS)
    assert moved > 0.7


def test_missing_key_falls_back_to_round_robin() -> None:
    cs = cands(3)
    ch = ConsistentHash([c.target for c in cs])
    assert Counter(ch.pick(cs, None).target.port for _ in range(30)) == {
        8000: 10,
        8001: 10,
        8002: 10,
    }
