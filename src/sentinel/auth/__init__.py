"""Authentication at the edge: verify callers once, in the gateway.

Upstreams receive the verified identity in ``X-Auth-*`` headers. Clients can
never set those headers themselves; they are stripped from every request.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Protocol

from sentinel.auth.apikey import ApiKeyAuthenticator
from sentinel.auth.base import AuthError, Identity, with_identity
from sentinel.auth.bearer import JwtAuthenticator
from sentinel.auth.models import ApiKeySettings, AuthSettings

__all__ = ["AuthError", "AuthRegistry", "Authenticator", "Identity", "with_identity"]


class Authenticator(Protocol):
    @property
    def settings(self) -> AuthSettings: ...

    async def authenticate(self, headers: Iterable[tuple[bytes, bytes]]) -> Identity: ...


def make_authenticator(settings: AuthSettings) -> Authenticator:
    if isinstance(settings, ApiKeySettings):
        return ApiKeyAuthenticator(settings)
    return JwtAuthenticator(settings)


class AuthRegistry:
    """Live authenticators, reconciled with each config. A provider whose settings
    did not change keeps its instance (and any cached state) across reloads."""

    def __init__(self) -> None:
        self._by_name: dict[str, Authenticator] = {}

    def sync(self, providers: Mapping[str, AuthSettings]) -> None:
        old = self._by_name
        new: dict[str, Authenticator] = {}
        for name, settings in providers.items():
            current = old.get(name)
            if current is None or current.settings != settings:
                current = make_authenticator(settings)
            new[name] = current
        self._by_name = new  # one reference swap, like the config itself

    def get(self, name: str) -> Authenticator:
        return self._by_name[name]
