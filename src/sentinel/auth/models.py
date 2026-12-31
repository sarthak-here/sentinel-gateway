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


# Asymmetric only. Allowing HS* next to RS* is the classic "algorithm confusion"
# hole: an attacker signs an HS256 token using the RSA *public* key as the HMAC
# secret. The gateway never holds a shared secret, so HS* is never accepted.
JWT_ALGORITHMS = frozenset(
    {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}
)


@dataclass(frozen=True, slots=True)
class JwtSettings:
    issuer: str
    audience: str
    jwks_url: str | None = None  # exactly one of jwks_url / jwks_file
    jwks_file: str | None = None
    algorithms: tuple[str, ...] = ("RS256",)
    leeway: float = 30.0  # seconds of clock skew tolerated on exp/nbf/iat
    cache_ttl: float = 300.0  # refetch the key set at most this often when all is well
    refresh_min_interval: float = 30.0  # unknown kid: refetch at most this often
    forward_token: bool = False  # pass Authorization on to the upstream


AuthSettings = ApiKeySettings | JwtSettings
