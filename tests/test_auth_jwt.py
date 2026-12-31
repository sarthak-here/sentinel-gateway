"""JWT auth through the gateway: validation, identity headers, JWKS cache and rotation."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
import pytest

from sentinel.config import Settings
from sentinel.gateway_config import ConfigError, ConfigHolder, parse_config
from sentinel.http.proxy import HttpProxy
from sentinel.server import Server
from tests.fakes import FakeUpstream
from tests.jwt_tools import AUDIENCE, ISSUER, IdentityProvider, SigningKey, identity_provider, mint


def gateway_config(app_port: int, jwks_url: str, **provider: Any) -> dict[str, Any]:
    return {
        "upstreams": {"app": {"targets": [f"127.0.0.1:{app_port}"]}},
        "auth": {
            "idp": {
                "type": "jwt",
                "jwks_url": jwks_url,
                "issuer": ISSUER,
                "audience": AUDIENCE,
                "algorithms": ["RS256", "ES256"],
                **provider,
            }
        },
        "routes": [{"path_prefix": "/", "upstream": "app", "auth": "idp"}],
    }


@asynccontextmanager
async def gateway(
    idp: IdentityProvider, **provider: Any
) -> AsyncIterator[tuple[httpx.AsyncClient, FakeUpstream]]:
    async with FakeUpstream() as app:
        config = parse_config(gateway_config(app.port, idp.jwks_url, **provider))
        proxy = Server(HttpProxy(Settings(), ConfigHolder(config)))
        await proxy.start()
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as client:
            yield client, app
        await proxy.shutdown()


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def test_valid_token_reaches_upstream_as_identity() -> None:
    key = SigningKey("k1")
    async with identity_provider(key) as idp, gateway(idp) as (client, app):
        resp = await client.get("/orders", headers=bearer(mint(key)))
        assert resp.status_code == 200
        seen = app.seen[-1].headers
        assert seen["x-auth-method"] == "jwt"
        assert seen["x-auth-subject"] == "user-42"
        assert "authorization" not in seen  # the token stays at the edge by default


async def test_forward_token_keeps_authorization() -> None:
    key = SigningKey("k1")
    async with identity_provider(key) as idp, gateway(idp, forward_token=True) as (client, app):
        token = mint(key)
        assert (await client.get("/", headers=bearer(token))).status_code == 200
        assert app.seen[-1].headers["authorization"] == f"Bearer {token}"


async def test_ec_keys_work_and_scheme_is_case_insensitive() -> None:
    key = SigningKey("ec1", alg="ES256")
    async with identity_provider(key) as idp, gateway(idp) as (client, _):
        resp = await client.get("/", headers={"Authorization": f"bEaReR {mint(key)}"})
        assert resp.status_code == 200


async def test_warm_cache_does_no_network_io() -> None:
    key = SigningKey("k1")
    async with identity_provider(key) as idp, gateway(idp) as (client, _):
        for _ in range(20):
            assert (await client.get("/", headers=bearer(mint(key)))).status_code == 200
        assert idp.fetches == 1


async def test_rotation_new_kid_triggers_one_refresh() -> None:
    old, new = SigningKey("2026-11"), SigningKey("2026-12")
    async with identity_provider(old) as idp, gateway(idp, refresh_min_interval=0) as (client, _):
        assert (await client.get("/", headers=bearer(mint(old)))).status_code == 200
        idp.published = [old, new]  # IdP publishes the new key, then starts using it
        assert (await client.get("/", headers=bearer(mint(new)))).status_code == 200
        assert (await client.get("/", headers=bearer(mint(old)))).status_code == 200
        assert idp.fetches == 2


async def test_concurrent_unknown_kid_requests_share_one_fetch() -> None:
    key = SigningKey("k1")
    # Rate limit off, so only single-flight can keep this to one fetch.
    async with identity_provider(key) as idp, gateway(idp, refresh_min_interval=0) as (client, _):
        token = mint(key)
        statuses = await asyncio.gather(
            *(client.get("/", headers=bearer(token)) for _ in range(30))
        )
        assert {r.status_code for r in statuses} == {200}
        assert idp.fetches == 1  # single flight: cold cache, 30 requests, one fetch


async def test_jwks_file_provider(tmp_path: Any) -> None:
    key = SigningKey("k1")
    path = tmp_path / "jwks.json"
    async with identity_provider(key) as idp:
        path.write_bytes(idp.document())
        async with FakeUpstream() as app:
            raw = gateway_config(app.port, idp.jwks_url)
            del raw["auth"]["idp"]["jwks_url"]
            raw["auth"]["idp"]["jwks_file"] = str(path)
            proxy = Server(HttpProxy(Settings(), ConfigHolder(parse_config(raw))))
            await proxy.start()
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as client:
                assert (await client.get("/", headers=bearer(mint(key)))).status_code == 200
            await proxy.shutdown()
        assert idp.fetches == 0


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"algorithms": ["HS256"]}, "algorithm-confusion"),
        ({"algorithms": ["RS256", "none"]}, "algorithms"),
        ({"algorithms": []}, "algorithms"),
        ({"jwks_url": "http://idp.example.com/jwks"}, "https"),
        ({"jwks_url": "ftp://localhost/jwks"}, "https"),
        ({"jwks_file": "/etc/jwks.json"}, "exactly one"),
        ({"issuer": ""}, "issuer"),
        ({"audience": None}, "audience"),
        ({"leeway": -1}, "leeway"),
        ({"secret": "x"}, "unknown"),
    ],
)
def test_invalid_jwt_config(change: dict[str, Any], message: str) -> None:
    raw = gateway_config(1, "https://idp.test/jwks")
    raw["auth"]["idp"].update(change)
    raw["auth"]["idp"] = {k: v for k, v in raw["auth"]["idp"].items() if v is not None}
    with pytest.raises(ConfigError, match=message):
        parse_config(raw)
