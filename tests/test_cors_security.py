"""CORS preflight/actual responses and security response headers at the edge."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
import pytest

from sentinel.auth.apikey import generate_key, hash_key
from sentinel.config import Settings
from sentinel.gateway_config import ConfigError, ConfigHolder, parse_config
from sentinel.http.proxy import HttpProxy
from sentinel.server import Server
from tests.fakes import FakeUpstream, Reply

APP = "https://app.example.com"
KEY = generate_key()


def config(port: int, cors: dict[str, Any] | None = None, **top: Any) -> dict[str, Any]:
    route: dict[str, Any] = {"path_prefix": "/api", "upstream": "app", "auth": "keys"}
    if cors is not None:
        route["cors"] = cors
    return {
        "upstreams": {"app": {"targets": [f"127.0.0.1:{port}"]}},
        "auth": {"keys": {"type": "api_key", "keys": [{"id": "web", "sha256": hash_key(KEY)}]}},
        "routes": [route, {"path_prefix": "/", "upstream": "app"}],
        **top,
    }


DEFAULT_CORS: dict[str, Any] = {
    "allow_origins": [APP],
    "allow_methods": ["GET", "POST", "DELETE"],
    "allow_headers": ["x-api-key", "content-type"],
    "expose_headers": ["x-request-id"],
    "allow_credentials": True,
    "max_age": 120,
}


@asynccontextmanager
async def gateway(
    cors: dict[str, Any] | None = DEFAULT_CORS, **top: Any
) -> AsyncIterator[tuple[httpx.AsyncClient, FakeUpstream]]:
    async with FakeUpstream() as app:
        holder = ConfigHolder(parse_config(config(app.port, cors, **top)))
        proxy = Server(HttpProxy(Settings(), holder))
        await proxy.start()
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as client:
            yield client, app
        await proxy.shutdown()


def preflight_headers(
    origin: str = APP, method: str = "DELETE", headers: str = ""
) -> dict[str, str]:
    out = {"Origin": origin, "Access-Control-Request-Method": method}
    if headers:
        out["Access-Control-Request-Headers"] = headers
    return out


async def test_preflight_is_answered_by_the_gateway_without_auth() -> None:
    async with gateway() as (client, app):
        resp = await client.options(
            "/api/items/1", headers=preflight_headers(headers="X-API-Key, Content-Type")
        )
        assert resp.status_code == 204
        h = resp.headers
        assert h["access-control-allow-origin"] == APP
        assert h["access-control-allow-credentials"] == "true"
        assert h["access-control-allow-methods"] == "GET, POST, DELETE"
        assert h["access-control-allow-headers"] == "x-api-key, content-type"
        assert h["access-control-max-age"] == "120"
        assert h["vary"] == "Origin"
        assert not app.seen  # never reached the upstream


async def test_preflight_keeps_the_connection_alive() -> None:
    async with gateway() as (client, app):
        await client.options("/api/x", headers=preflight_headers())
        await client.get("/public")
        assert app.connections == 1
        resp = await client.get("/api/x", headers={"X-API-Key": KEY})
        assert resp.status_code == 200


@pytest.mark.parametrize(
    "headers",
    [
        preflight_headers(origin="https://evil.example"),
        preflight_headers(origin="https://app.example.com.evil.example"),
        preflight_headers(method="PATCH"),
        preflight_headers(headers="x-api-key, x-admin"),
    ],
    ids=["origin", "origin-suffix", "method", "header"],
)
async def test_disallowed_preflight_gets_403_without_cors_headers(headers: dict[str, str]) -> None:
    async with gateway() as (client, app):
        resp = await client.options("/api/x", headers=headers)
        assert resp.status_code == 403
        assert "access-control-allow-origin" not in resp.headers
        assert not app.seen


async def test_actual_request_gets_cors_headers_and_upstream_ones_are_replaced() -> None:
    async with gateway() as (client, app):
        app.routes["/api/x"] = lambda _: Reply(
            headers=[("Access-Control-Allow-Origin", "*"), ("X-Request-Id", "r1")]
        )
        resp = await client.get("/api/x", headers={"Origin": APP, "X-API-Key": KEY})
        assert resp.status_code == 200
        assert resp.headers.get_list("access-control-allow-origin") == [APP]
        assert resp.headers["access-control-expose-headers"] == "x-request-id"


async def test_disallowed_origin_is_still_forwarded_but_gets_no_cors_headers() -> None:
    # CORS is not access control: the browser hides the response, curl does not.
    async with gateway() as (client, app):
        resp = await client.get(
            "/api/x", headers={"Origin": "https://evil.example", "X-API-Key": KEY}
        )
        assert resp.status_code == 200
        assert "access-control-allow-origin" not in resp.headers
        assert len(app.seen) == 1


async def test_gateway_errors_carry_cors_headers() -> None:
    # Otherwise a browser app sees a CORS failure instead of the 401 it could handle.
    async with gateway() as (client, _):
        resp = await client.get("/api/x", headers={"Origin": APP})
        assert resp.status_code == 401
        assert resp.headers["access-control-allow-origin"] == APP


async def test_any_origin_without_credentials_uses_star() -> None:
    async with gateway({"allow_origins": ["*"]}) as (client, _):
        resp = await client.get("/api/x", headers={"Origin": "https://x.test", "X-API-Key": KEY})
        assert resp.headers["access-control-allow-origin"] == "*"
        assert "access-control-allow-credentials" not in resp.headers


async def test_routes_without_cors_pass_upstream_cors_headers_through() -> None:
    async with gateway() as (client, app):
        app.routes["/other"] = lambda _: Reply(headers=[("Access-Control-Allow-Origin", "*")])
        resp = await client.get("/other", headers={"Origin": APP})
        assert resp.headers["access-control-allow-origin"] == "*"


async def test_security_headers_added_and_fingerprints_removed() -> None:
    async with gateway() as (client, app):
        app.routes["/page"] = lambda _: Reply(
            headers=[
                ("Server", "Apache/2.4.1"),
                ("X-Powered-By", "PHP/5.6"),
                ("X-Frame-Options", "SAMEORIGIN"),
            ]
        )
        resp = await client.get("/page")
        h = resp.headers
        assert "server" not in h
        assert "x-powered-by" not in h
        assert h["x-content-type-options"] == "nosniff"
        assert h["referrer-policy"] == "no-referrer"
        assert h.get_list("x-frame-options") == ["SAMEORIGIN"]  # upstream's choice wins


async def test_security_headers_can_be_turned_off() -> None:
    async with gateway(security_headers=False) as (client, app):
        app.routes["/page"] = lambda _: Reply(headers=[("Server", "Apache")])
        resp = await client.get("/page")
        assert resp.headers["server"] == "Apache"
        assert "x-content-type-options" not in resp.headers


@pytest.mark.parametrize(
    ("cors", "message"),
    [
        ({"allow_origins": ["*"], "allow_credentials": True}, "credentials"),
        (
            {"allow_origins": [APP], "allow_headers": ["*"], "allow_credentials": True},
            "credentials",
        ),
        ({"allow_origins": ["https://app.example.com/path"]}, "allow_origins"),
        ({"allow_origins": ["app.example.com"]}, "allow_origins"),
        ({"allow_origins": []}, "allow_origins"),
        ({}, "allow_origins"),
        ({"allow_origins": [APP], "allow_methods": ["get"]}, "allow_methods"),
        ({"allow_origins": [APP], "max_age": -1}, "max_age"),
        ({"allow_origins": [APP], "origins": [APP]}, "unknown"),
    ],
)
def test_invalid_cors_config(cors: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        parse_config(config(1, cors))
