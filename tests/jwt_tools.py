"""Test identity provider: RSA/EC signing keys, a JWKS document and token minting."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

from tests.fakes import FakeUpstream, Reply, Seen

ISSUER = "https://idp.test"
AUDIENCE = "sentinel-api"


@dataclass
class SigningKey:
    kid: str
    alg: str = "RS256"
    private: Any = None

    def __post_init__(self) -> None:
        if self.private is None:
            self.private = (
                ec.generate_private_key(ec.SECP256R1())
                if self.alg.startswith("ES")
                else rsa.generate_private_key(public_exponent=65537, key_size=2048)
            )

    def public_jwk(self) -> dict[str, Any]:
        algorithm = ECAlgorithm if self.alg.startswith("ES") else RSAAlgorithm
        jwk: dict[str, Any] = algorithm.to_jwk(self.private.public_key(), as_dict=True)
        return {**jwk, "kid": self.kid, "alg": self.alg, "use": "sig"}


@dataclass
class IdentityProvider:
    """Serves ``/jwks`` from a FakeUpstream; rotate keys by editing ``published``."""

    published: list[SigningKey] = field(default_factory=list)
    server: FakeUpstream | None = None
    down: bool = False

    @property
    def jwks_url(self) -> str:
        assert self.server is not None
        return f"http://127.0.0.1:{self.server.port}/jwks"

    @property
    def fetches(self) -> int:
        assert self.server is not None
        return sum(1 for s in self.server.seen if s.target == "/jwks")

    def document(self) -> bytes:
        return json.dumps({"keys": [k.public_jwk() for k in self.published]}).encode()

    def jwks(self, _seen: Seen) -> Reply:
        if self.down:
            return Reply(status=503, body=b"down")
        return Reply(headers=[("content-type", "application/json")], body=self.document())


@asynccontextmanager
async def identity_provider(*keys: SigningKey) -> AsyncIterator[IdentityProvider]:
    idp = IdentityProvider(published=list(keys))
    async with FakeUpstream() as server:
        server.routes["/jwks"] = idp.jwks
        idp.server = server
        yield idp


def claims(**overrides: Any) -> dict[str, Any]:
    now = int(time.time())
    base = {"iss": ISSUER, "aud": AUDIENCE, "sub": "user-42", "iat": now, "exp": now + 300}
    base.update(overrides)
    return {k: v for k, v in base.items() if v is not None}  # None removes a claim


def mint(key: SigningKey, **overrides: Any) -> str:
    return jwt.encode(claims(**overrides), key.private, algorithm=key.alg, headers={"kid": key.kid})


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def forge(header: dict[str, Any], payload: dict[str, Any], signature: bytes = b"") -> str:
    """Build a token by hand (no library guard rails), as an attacker would."""
    head = b64url(json.dumps(header).encode())
    body = b64url(json.dumps(payload).encode())
    return f"{head}.{body}.{b64url(signature)}"


def forge_hs256_with_public_key(key: SigningKey, **overrides: Any) -> str:
    """Algorithm confusion: HMAC-sign with the RSA *public* key (which is public)
    as the secret. A verifier that lets the token pick its algorithm and passes
    the same key to HMAC would accept this."""
    public_pem = key.private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    head = b64url(json.dumps({"alg": "HS256", "typ": "JWT", "kid": key.kid}).encode())
    body = b64url(json.dumps(claims(**overrides)).encode())
    mac = hmac.new(public_pem, f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{b64url(mac)}"
