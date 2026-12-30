"""Retry helpers: jittered backoff and a retry budget."""

from __future__ import annotations

import random
from collections.abc import Callable

from sentinel.routing import RetryPolicy


def backoff_delay(
    retry_number: int, policy: RetryPolicy, rand: Callable[[], float] = random.random
) -> float:
    """Exponential backoff with "full jitter": uniform(0, min(cap, base * 2^(n-1))).

    Without jitter, every client that failed at the same moment retries at the
    same moment, and the synchronized wave knocks the recovering upstream over
    again. Spreading retries randomly over the window avoids that.
    """
    ceiling = min(policy.backoff_max, policy.backoff_base * 2 ** (retry_number - 1))
    return rand() * ceiling


class RetryBudget:
    """Caps retries to a fraction of normal traffic (per upstream).

    Per-request retry limits are not enough: if an upstream is failing for
    everyone, "3 retries each" quadruples the load at the worst possible time
    (a retry storm). Each request deposits ``ratio`` tokens and each retry
    spends one, so retries can add at most ``ratio`` extra load in steady state;
    ``reserve`` allows small bursts on low traffic.
    """

    def __init__(self, ratio: float, reserve: float = 10.0) -> None:
        self.ratio = ratio
        self.reserve = reserve
        self.tokens = reserve

    def on_request(self) -> None:
        self.tokens = min(self.reserve, self.tokens + self.ratio)

    def can_retry(self) -> bool:
        return self.tokens >= 1

    def spend(self) -> bool:
        if self.tokens < 1:
            return False
        self.tokens -= 1
        return True
