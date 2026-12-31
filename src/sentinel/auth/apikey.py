"""API key authentication."""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Iterable

from sentinel.auth.base import AuthError, Identity
from sentinel.auth.models import ApiKeySettings


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def generate_key(prefix: str = "sk") -> str:
    """32 random bytes (256 bits), URL-safe. The prefix makes leaked keys easy to
    spot in logs and code (secret scanners look for known prefixes)."""
    return f"{prefix}_{secrets.token_urlsafe(32)}"


class ApiKeyAuthenticator:
    def __init__(self, settings: ApiKeySettings) -> None:
        self.settings = settings
        self._header = settings.header.lower().encode()
        self._challenge = f'ApiKey realm="sentinel", header="{settings.header}"'

    async def authenticate(self, headers: Iterable[tuple[bytes, bytes]]) -> Identity:
        values = [v for n, v in headers if n == self._header]
        if len(values) != 1:
            raise AuthError("missing or repeated API key", self._challenge)
        # The dict compares SHA-256 digests, never the raw key. An attacker cannot
        # choose which digest they probe, so lookup timing reveals nothing useful.
        key_id = self.settings.keys.get(hash_key(values[0].decode("latin-1")))
        if key_id is None:
            raise AuthError("unknown API key", self._challenge)
        return Identity(method="api_key", subject=key_id, strip=(self._header,))


def main() -> None:
    """``sentinel-keygen``: print a new API key and the hash to put in the config."""
    key = generate_key()
    print(f"key (give to the client, shown once): {key}")
    print(f"sha256 (put in the gateway config):   {hash_key(key)}")
