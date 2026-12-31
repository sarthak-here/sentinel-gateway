"""API key auth: hashed keys in config, credential not forwarded, identity headers."""

from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest

from sentinel.auth.apikey import generate_key, hash_key
from sentinel.config import Settings
from sentinel.gateway_config import ConfigError, ConfigHolder, parse_config
from sentinel.http.proxy import HttpProxy
from sentinel.server import Server
from tests.fakes import FakeUpstream

KEY = generate_key()
OTHER_KEY = generate_key()


def _config(port: int, **provider: Any) -> dict[str, Any]:
    return {
        "upstreams": {"app": {"targets": [f"127.0.0.1:{port}"]}},
        "auth": {
            "keys": {
                "type": "api_key",
                "keys": [{"id": "ci-bot", "sha256": hash_key(KEY)}],
                **provider,
            }
        },
        "routes": [
            {"path_prefix": "/private", "upstream": "app", "auth": "keys"},
            {"path_prefix": "/", "upstream": "app"},
        ],
    }


@pytest.fixture
async def gateway() -> AsyncIterator[tuple[httpx.AsyncClient, FakeUpstream]]:
    async with FakeUpstream() as app:
        proxy = Server(HttpProxy(Settings(), ConfigHolder(parse_config(_config(app.port)))))
        await proxy.start()
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as client:
            yield client, app
        await proxy.shutdown()


async def test_valid_key_passes_with_identity_and_without_the_key(
    gateway: tuple[httpx.AsyncClient, FakeUpstream],
) -> None:
    client, app = gateway
    resp = await client.get("/private/x", headers={"X-API-Key": KEY})
    assert resp.status_code == 200
    seen = app.seen[-1].headers
    assert seen["x-auth-method"] == "api_key"
    assert seen["x-auth-subject"] == "ci-bot"
    assert "x-api-key" not in seen  # the upstream never sees the secret


@pytest.mark.parametrize(
    "headers",
    [{}, {"X-API-Key": OTHER_KEY}, {"X-API-Key": ""}, {"X-API-Key": hash_key(KEY)}],
    ids=["missing", "unknown", "empty", "the-hash-itself"],
)
async def test_bad_keys_get_401_with_challenge(
    gateway: tuple[httpx.AsyncClient, FakeUpstream], headers: dict[str, str]
) -> None:
    client, app = gateway
    resp = await client.get("/private/x", headers=headers)
    assert resp.status_code == 401
    assert resp.headers["www-authenticate"].startswith("ApiKey ")
    assert not app.seen


async def test_repeated_key_header_is_rejected(
    gateway: tuple[httpx.AsyncClient, FakeUpstream],
) -> None:
    client, app = gateway
    resp = await client.get("/private/x", headers=[("X-API-Key", KEY), ("X-API-Key", KEY)])
    assert resp.status_code == 401
    assert not app.seen


async def test_public_route_needs_no_key_and_spoofed_identity_is_stripped(
    gateway: tuple[httpx.AsyncClient, FakeUpstream],
) -> None:
    client, app = gateway
    resp = await client.get(
        "/public", headers={"X-Auth-Subject": "admin", "X-Auth-Method": "api_key"}
    )
    assert resp.status_code == 200
    seen = app.seen[-1].headers
    assert "x-auth-subject" not in seen
    assert "x-auth-method" not in seen


async def test_spoofed_identity_cannot_override_the_verified_one(
    gateway: tuple[httpx.AsyncClient, FakeUpstream],
) -> None:
    client, app = gateway
    resp = await client.get("/private/x", headers={"X-API-Key": KEY, "X-Auth-Subject": "admin"})
    assert resp.status_code == 200
    subjects = [v for n, v in app.seen[-1].raw_headers if n == "x-auth-subject"]
    assert subjects == ["ci-bot"]


async def test_unauthenticated_upload_is_refused_before_100_continue(
    gateway: tuple[httpx.AsyncClient, FakeUpstream],
) -> None:
    client, app = gateway
    resp = await client.post(
        "/private/upload", content=b"x" * 1000, headers={"Expect": "100-continue"}
    )
    assert resp.status_code == 401
    assert not app.seen


async def test_custom_header_name() -> None:
    async with FakeUpstream() as app:
        config = parse_config(_config(app.port, header="Authorization-Key"))
        proxy = Server(HttpProxy(Settings(), ConfigHolder(config)))
        await proxy.start()
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as client:
            assert (await client.get("/private", headers={"X-API-Key": KEY})).status_code == 401
            ok = await client.get("/private", headers={"Authorization-Key": KEY})
            assert ok.status_code == 200
            assert "authorization-key" not in app.seen[-1].headers
        await proxy.shutdown()


async def test_reload_revokes_a_key() -> None:
    async with FakeUpstream() as app:
        holder = ConfigHolder(parse_config(_config(app.port)))
        proxy = Server(HttpProxy(Settings(), holder))
        await proxy.start()
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as client:
            assert (await client.get("/private", headers={"X-API-Key": KEY})).status_code == 200
            rotated = _config(app.port)
            rotated["auth"]["keys"]["keys"] = [{"id": "ci-bot-2", "sha256": hash_key(OTHER_KEY)}]
            holder.apply(parse_config(rotated))
            assert (await client.get("/private", headers={"X-API-Key": KEY})).status_code == 401
            new = await client.get("/private", headers={"X-API-Key": OTHER_KEY})
            assert new.status_code == 200
            assert app.seen[-1].headers["x-auth-subject"] == "ci-bot-2"
        await proxy.shutdown()


def test_keys_are_random_and_long() -> None:
    keys = {generate_key() for _ in range(100)}
    assert len(keys) == 100
    assert all(k.startswith("sk_") and len(k) >= 40 for k in keys)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"type": "basic"}, "type"),
        ({"keys": []}, "keys"),
        ({"keys": [{"id": "a", "sha256": "not-hex"}]}, "sha256"),
        ({"keys": [{"id": "a", "sha256": KEY}]}, "sha256"),  # raw key pasted by mistake
        ({"keys": [{"id": "", "sha256": hash_key(KEY)}]}, "id"),
        (
            {"keys": [{"id": "a", "sha256": hash_key(KEY)}, {"id": "b", "sha256": hash_key(KEY)}]},
            "duplicate",
        ),
        ({"header": "Host"}, "header"),
        ({"header": "bad header"}, "header"),
        ({"secret": "x"}, "unknown"),
    ],
)
def test_invalid_provider_config(change: dict[str, Any], message: str) -> None:
    raw = _config(1)
    raw["auth"]["keys"].update(change)
    with pytest.raises(ConfigError, match=message):
        parse_config(raw)


def test_route_with_unknown_provider_is_rejected() -> None:
    raw = _config(1)
    raw["routes"][0]["auth"] = "nope"
    with pytest.raises(ConfigError, match="unknown auth provider"):
        parse_config(raw)
