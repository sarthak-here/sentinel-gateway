"""Types shared by all authenticators."""

from __future__ import annotations

from dataclasses import dataclass

Headers = list[tuple[bytes, bytes]]

# Identity headers the gateway sets for upstreams. Any incoming header with this
# prefix is removed first, so a client can never claim an identity itself.
IDENTITY_PREFIX = b"x-auth-"


@dataclass(frozen=True, slots=True)
class Identity:
    method: str  # "api_key" | "jwt"
    subject: str  # key id, or the JWT "sub" claim
    strip: tuple[bytes, ...] = ()  # credential headers not to forward upstream

    def headers(self) -> Headers:
        return [
            (IDENTITY_PREFIX + b"method", self.method.encode()),
            (IDENTITY_PREFIX + b"subject", self.subject.encode("utf-8")),
        ]


class AuthError(Exception):
    """Authentication failed: answer 401 with a WWW-Authenticate challenge."""

    status = 401

    def __init__(self, detail: str, challenge: str) -> None:
        super().__init__(detail)
        self.challenge = challenge

    def headers(self) -> Headers:
        return [(b"www-authenticate", self.challenge.encode())]


def with_identity(headers: Headers, identity: Identity | None) -> Headers:
    """Drop client-supplied identity headers (always) and the credential that was
    just verified, then add the verified identity."""
    out = [
        (n, v)
        for n, v in headers
        if not n.startswith(IDENTITY_PREFIX) and (identity is None or n not in identity.strip)
    ]
    if identity is not None:
        out.extend(identity.headers())
    return out
