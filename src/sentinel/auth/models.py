"""Auth provider settings (immutable, part of the gateway config)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class ApiKeySettings:
    """API keys are random, high-entropy secrets, so a fast hash (SHA-256) is the
    right tool: there is nothing to brute-force, unlike human passwords, which
    need a slow hash (bcrypt/argon2) that would cost ~100 ms on every request.
    The config holds hashes only, so a leaked config does not leak working keys."""

    header: str = "X-API-Key"
    keys: Mapping[str, str] = field(default_factory=dict)  # hash -> id


AuthSettings = ApiKeySettings
