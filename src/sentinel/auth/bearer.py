"""JWT bearer-token authentication (RFC 6750 challenges, RFC 8725 practices)."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

import jwt

from sentinel.auth.base import AuthError, Identity
from sentinel.auth.jwks import Fetcher, JwksCache, file_fetcher, url_fetcher
from sentinel.auth.models import JwtSettings

_REALM = 'Bearer realm="sentinel"'
_REQUIRED_CLAIMS = ["exp", "iss", "aud", "sub"]


def _invalid(detail: str, description: str | None = None) -> AuthError:
    challenge = f'{_REALM}, error="invalid_token"'
    if description:  # only for reasons that help an honest client (e.g. "expired")
        challenge += f', error_description="{description}"'
    return AuthError(detail, challenge)


def bearer_token(headers: Iterable[tuple[bytes, bytes]]) -> str:
    values = [v for n, v in headers if n == b"authorization"]
    if not values:
        raise AuthError("missing bearer token", _REALM)  # no error code: RFC 6750 3.1
    if len(values) > 1:
        raise _invalid("repeated Authorization header")
    scheme, _, token = values[0].decode("latin-1").strip().partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise _invalid("Authorization is not a bearer token")
    return token.strip()


class JwtAuthenticator:
    def __init__(self, settings: JwtSettings, fetch: Fetcher | None = None) -> None:
        self.settings = settings
        if fetch is None:
            fetch = (
                url_fetcher(settings.jwks_url)
                if settings.jwks_url
                else file_fetcher(str(settings.jwks_file))
            )
        self.keys = JwksCache(
            fetch, ttl=settings.cache_ttl, refresh_min_interval=settings.refresh_min_interval
        )

    async def authenticate(self, headers: Iterable[tuple[bytes, bytes]]) -> Identity:
        token = bearer_token(headers)
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError:
            raise _invalid("malformed token") from None
        # The header is attacker-controlled: decide everything from config, not from it.
        alg, kid = header.get("alg"), header.get("kid")
        if alg not in self.settings.algorithms:  # also rejects alg=none and HS*
            raise _invalid(f"algorithm {alg!r} not allowed")
        if not isinstance(kid, str) or not kid:
            raise _invalid("token has no kid")
        key = await self.keys.get(kid)
        if key is None:
            raise _invalid(f"unknown signing key {kid!r}")
        claims = self._decode(token, key, alg)
        sub = claims["sub"]
        if not isinstance(sub, str) or not sub:
            raise _invalid("sub must be a non-empty string")
        strip = () if self.settings.forward_token else (b"authorization",)
        return Identity(method="jwt", subject=sub, strip=strip)

    def _decode(self, token: str, key: jwt.PyJWK, alg: str) -> dict[str, Any]:
        s = self.settings
        try:
            # Pass the PyJWK itself, not its raw key: PyJWT then verifies with the
            # algorithm the JWK is bound to and refuses a token claiming another
            # one (RFC 8725 3.1). With a raw key, an RS256 key would verify PS256.
            return jwt.decode(
                token,
                key=key,
                algorithms=[alg],
                audience=s.audience,
                issuer=s.issuer,
                leeway=s.leeway,
                options={"require": _REQUIRED_CLAIMS},
            )
        except jwt.ExpiredSignatureError:
            raise _invalid("token expired", "token expired") from None
        except jwt.PyJWTError as exc:
            raise _invalid(f"invalid token: {exc}") from None
