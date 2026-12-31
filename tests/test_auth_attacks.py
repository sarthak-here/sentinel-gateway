"""Attacks on JWT auth. Each one must end in 401 with nothing reaching the upstream."""

import time
import uuid
from collections.abc import AsyncIterator
from typing import Any

import httpx
import jwt
import pytest

from sentinel.auth.jwks import JwksCache
from tests.fakes import FakeUpstream
from tests.jwt_tools import (
    IdentityProvider,
    SigningKey,
    claims,
    forge,
    forge_hs256_with_public_key,
    identity_provider,
    mint,
)
from tests.test_auth_jwt import bearer, gateway

KEY = SigningKey("k1")
ATTACKER = SigningKey("k1")  # same kid, a different private key

Gateway = tuple[httpx.AsyncClient, FakeUpstream, IdentityProvider]


@pytest.fixture
async def gw() -> AsyncIterator[Gateway]:
    async with identity_provider(KEY) as idp, gateway(idp, leeway=30) as (client, app):
        # Warm the cache with a good token, so the tests below exercise validation.
        assert (await client.get("/", headers=bearer(mint(KEY)))).status_code == 200
        app.seen.clear()
        yield client, app, idp


async def rejected(gw: Gateway, token: str, **headers: str) -> httpx.Response:
    client, app, _ = gw
    resp = await client.get("/", headers=headers or bearer(token))
    assert resp.status_code == 401, resp.text
    assert resp.headers["www-authenticate"].startswith('Bearer realm="sentinel"')
    assert not app.seen
    return resp


def ago(seconds: int) -> int:
    return int(time.time()) - seconds


# ------------------------------------------------------------- forged tokens


async def test_alg_none_is_rejected(gw: Gateway) -> None:
    await rejected(gw, forge({"alg": "none", "kid": "k1"}, claims()))


@pytest.mark.parametrize("alg", ["None", "NONE", "nOnE"])
async def test_alg_none_case_variants_are_rejected(gw: Gateway, alg: str) -> None:
    await rejected(gw, forge({"alg": alg, "kid": "k1"}, claims()))


async def test_hs256_signed_with_the_public_key_is_rejected(gw: Gateway) -> None:
    await rejected(gw, forge_hs256_with_public_key(KEY))


async def test_token_signed_by_another_key_with_a_known_kid(gw: Gateway) -> None:
    await rejected(gw, mint(ATTACKER))


async def test_payload_tampered_after_signing(gw: Gateway) -> None:
    head, _, sig = mint(KEY).split(".")
    _, body, _ = forge({}, claims(sub="admin")).split(".")
    await rejected(gw, f"{head}.{body}.{sig}")


async def test_alg_not_matching_the_jwk_is_rejected(gw: Gateway) -> None:
    # ES256 is allowed by config, but key k1 is published as RS256.
    ec = SigningKey("k1", alg="ES256")
    await rejected(gw, mint(ec))


# ------------------------------------------------------------------ claims


async def test_expired_token_says_so(gw: Gateway) -> None:
    resp = await rejected(gw, mint(KEY, exp=ago(60)))
    assert 'error_description="token expired"' in resp.headers["www-authenticate"]


async def test_recently_expired_token_is_within_leeway(gw: Gateway) -> None:
    client, _, _ = gw
    resp = await client.get("/", headers=bearer(mint(KEY, exp=ago(10))))
    assert resp.status_code == 200


async def test_not_yet_valid_token(gw: Gateway) -> None:
    await rejected(gw, mint(KEY, nbf=ago(-120)))


@pytest.mark.parametrize(
    "overrides",
    [
        {"aud": "another-api"},
        {"iss": "https://evil.test"},
        {"exp": None},
        {"aud": None},
        {"iss": None},
        {"sub": None},
        {"sub": ""},
        {"sub": 42},
    ],
    ids=["wrong-aud", "wrong-iss", "no-exp", "no-aud", "no-iss", "no-sub", "empty-sub", "int-sub"],
)
async def test_bad_claims(gw: Gateway, overrides: dict[str, Any]) -> None:
    await rejected(gw, mint(KEY, **overrides))


# -------------------------------------------------------- malformed requests


@pytest.mark.parametrize("token", ["abc", "a.b.c", "....", "eyJ.eyJ.sig"])
async def test_malformed_tokens(gw: Gateway, token: str) -> None:
    await rejected(gw, token)


async def test_token_without_kid(gw: Gateway) -> None:
    token = jwt.encode(claims(), KEY.private, algorithm="RS256")
    await rejected(gw, token)


@pytest.mark.parametrize(
    "authorization", ["", "Bearer", "Bearer a b", "Basic dXNlcjpwYXNz", "Token abc"]
)
async def test_missing_or_wrong_scheme(gw: Gateway, authorization: str) -> None:
    await rejected(gw, "", Authorization=authorization)


async def test_no_authorization_header_gets_a_bare_challenge(gw: Gateway) -> None:
    client, app, _ = gw
    resp = await client.get("/")
    assert resp.status_code == 401
    assert resp.headers["www-authenticate"] == 'Bearer realm="sentinel"'  # RFC 6750 3.1
    assert not app.seen


async def test_repeated_authorization_header(gw: Gateway) -> None:
    client, app, _ = gw
    token = mint(KEY)
    resp = await client.get(
        "/", headers=[("Authorization", f"Bearer {token}"), ("Authorization", "Bearer x")]
    )
    assert resp.status_code == 401
    assert not app.seen


# ------------------------------------------------------------- key handling


async def test_random_kids_cannot_hammer_the_idp(gw: Gateway) -> None:
    _, _, idp = gw
    for _ in range(25):
        await rejected(gw, mint(SigningKey(uuid.uuid4().hex, private=ATTACKER.private)))
    assert idp.fetches <= 2  # the warm-up fetch, plus at most one rate-limited refresh


async def test_idp_outage_keeps_the_last_good_keys() -> None:
    async with (
        identity_provider(KEY) as idp,
        gateway(idp, cache_ttl=0, refresh_min_interval=0) as (client, _),
    ):
        assert (await client.get("/", headers=bearer(mint(KEY)))).status_code == 200
        idp.down = True
        for _ in range(3):  # every request tries to refresh (ttl 0), every fetch fails
            assert (await client.get("/", headers=bearer(mint(KEY)))).status_code == 200
        assert idp.fetches == 4


async def test_key_removed_from_jwks_stops_working_after_refresh() -> None:
    old, new = SigningKey("old"), SigningKey("new")
    async with (
        identity_provider(old, new) as idp,
        gateway(idp, cache_ttl=0, refresh_min_interval=0) as (client, _),
    ):
        assert (await client.get("/", headers=bearer(mint(old)))).status_code == 200
        idp.published = [new]  # old key revoked (e.g. it leaked)
        assert (await client.get("/", headers=bearer(mint(old)))).status_code == 401
        assert (await client.get("/", headers=bearer(mint(new)))).status_code == 200


async def test_refresh_rate_limit_lifts_after_the_interval() -> None:
    now = [0.0]
    fetched: list[int] = []
    document = IdentityProvider(published=[KEY]).document()

    async def fetch() -> bytes:
        fetched.append(1)
        return document

    cache = JwksCache(fetch, ttl=300, refresh_min_interval=30, clock=lambda: now[0])
    assert await cache.get("k1") is not None
    assert await cache.get("unknown") is None
    assert len(fetched) == 1  # 0 s since the last fetch: rate limited
    now[0] = 31
    assert await cache.get("unknown") is None
    assert len(fetched) == 2  # interval passed: one refresh allowed
    now[0] = 400
    assert await cache.get("k1") is not None
    assert len(fetched) == 3  # ttl expired: refreshed even for a known kid


# The two tests below pin down the gateway's own checks. Without them PyJWT
# would still reject the tokens above (defence in depth), so the tests above
# alone would keep passing if these checks were deleted.


async def test_disallowed_alg_is_refused_before_any_key_lookup() -> None:
    async with identity_provider(KEY) as idp, gateway(idp, refresh_min_interval=0) as (client, _):
        assert (await client.get("/", headers=bearer(mint(KEY)))).status_code == 200
        for alg in ("none", "HS256"):
            token = forge({"alg": alg, "kid": uuid.uuid4().hex}, claims())
            assert (await client.get("/", headers=bearer(token))).status_code == 401
        assert idp.fetches == 1  # an unknown kid would have triggered a refresh


async def test_key_is_only_used_with_its_declared_alg() -> None:
    # A real RSA key published for RS256, used to sign PS256: valid signature,
    # both algorithms allowed, but the JWK says "alg": "RS256" (RFC 8725 3.1).
    as_pss = SigningKey("k1", alg="PS256", private=KEY.private)
    async with (
        identity_provider(KEY) as idp,
        gateway(idp, algorithms=["RS256", "PS256"]) as (client, _),
    ):
        assert (await client.get("/", headers=bearer(mint(KEY)))).status_code == 200
        assert (await client.get("/", headers=bearer(mint(as_pss)))).status_code == 401
