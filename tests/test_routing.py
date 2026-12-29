from typing import Any

import pytest

from sentinel.gateway_config import ConfigError, parse_config
from sentinel.routing import (
    BadTargetError,
    Route,
    Router,
    Target,
    normalize_host,
    request_path,
)

# ---------------------------------------------------------------- Router


def router(*routes: Route) -> Router:
    return Router(routes)


def test_longest_prefix_wins_regardless_of_order() -> None:
    r = router(Route("root", "/"), Route("api", "/api"), Route("v2", "/api/v2"))
    assert r.match(None, "/api/v2/users").upstream == "v2"  # type: ignore[union-attr]
    assert r.match(None, "/api/v1").upstream == "api"  # type: ignore[union-attr]
    assert r.match(None, "/home").upstream == "root"  # type: ignore[union-attr]


@pytest.mark.parametrize(
    ("path", "matches"),
    [("/users", True), ("/users/", True), ("/users/7", True), ("/usersx", False), ("/user", False)],
)
def test_prefix_matches_on_segment_boundaries(path: str, matches: bool) -> None:
    assert Route("u", "/users").path_matches(path) is matches
    assert Route("u", "/users/").path_matches(path) is matches  # trailing slash is equivalent


def test_host_specificity_beats_path_length() -> None:
    r = router(Route("any-long", "/api/v1/deep"), Route("exact-root", "/", host="api.test"))
    assert r.match("api.test", "/api/v1/deep").upstream == "exact-root"  # type: ignore[union-attr]
    assert r.match("other.test", "/api/v1/deep").upstream == "any-long"  # type: ignore[union-attr]


def test_exact_host_beats_wildcard_and_longer_wildcard_wins() -> None:
    r = router(
        Route("wild", "/", host="*.test"),
        Route("wild-deeper", "/", host="*.eu.test"),
        Route("exact", "/", host="api.eu.test"),
    )
    assert r.match("api.eu.test", "/").upstream == "exact"  # type: ignore[union-attr]
    assert r.match("shop.eu.test", "/").upstream == "wild-deeper"  # type: ignore[union-attr]
    assert r.match("shop.test", "/").upstream == "wild"  # type: ignore[union-attr]


def test_wildcard_needs_a_subdomain() -> None:
    route = Route("w", "/", host="*.example.com")
    assert route.host_matches("a.example.com")
    assert route.host_matches("a.b.example.com")
    assert not route.host_matches("example.com")
    assert not route.host_matches("badexample.com")


def test_host_route_does_not_block_fallback_when_path_misses() -> None:
    r = router(Route("api", "/api", host="x.test"), Route("fallback", "/"))
    assert r.match("x.test", "/other").upstream == "fallback"  # type: ignore[union-attr]


def test_declaration_order_breaks_ties() -> None:
    r = router(Route("first", "/same"), Route("second", "/same"))
    assert r.match(None, "/same").upstream == "first"  # type: ignore[union-attr]


def test_no_match_returns_none() -> None:
    assert router(Route("a", "/a", host="a.test")).match("b.test", "/a") is None
    assert router(Route("a", "/a")).match(None, "/b") is None


@pytest.mark.parametrize(
    ("prefix", "target", "expected"),
    [
        ("/users", b"/users/42?x=1", b"/42?x=1"),
        ("/users", b"/users", b"/"),
        ("/users", b"/users?x=1", b"/?x=1"),
        ("/users/", b"/users/42", b"/42"),
        ("/", b"/anything", b"/anything"),
    ],
)
def test_strip_prefix_rewrite(prefix: str, target: bytes, expected: bytes) -> None:
    assert Route("u", prefix, strip_prefix=True).rewrite(target) == expected
    assert Route("u", prefix).rewrite(target) == target


# ---------------------------------------------------------------- targets and hosts


@pytest.mark.parametrize(
    ("target", "path"),
    [
        (b"/a/b?q=1", "/a/b"),
        (b"/a#frag", "/a"),
        (b"http://example.com/x/y?z", "/x/y"),
        (b"https://example.com", "/"),
        (b"/files/v1.2/a..b", "/files/v1.2/a..b"),  # dots inside a segment are fine
    ],
)
def test_request_path(target: bytes, path: str) -> None:
    assert request_path(target) == path


@pytest.mark.parametrize(
    "target",
    [b"/a/../b", b"/..", b"/a/./b", b"/a/.", b"/%2e%2e/x", b"/a/%2E/b", b"/.%2e/x", b"*", b"x"],
)
def test_request_path_rejects_dot_segments_and_odd_forms(target: bytes) -> None:
    with pytest.raises(BadTargetError):
        request_path(target)


@pytest.mark.parametrize(
    ("raw", "host"),
    [
        (b"API.Test", "api.test"),
        (b"api.test:8080", "api.test"),
        (b"api.test.", "api.test"),
        (b"[::1]:8080", "::1"),
        (b"[2001:db8::1]", "2001:db8::1"),
        (b"", None),
        (None, None),
    ],
)
def test_normalize_host(raw: bytes | None, host: str | None) -> None:
    assert normalize_host(raw) == host


def test_target_authority_brackets_ipv6() -> None:
    assert Target("::1", 80).authority == "[::1]:80"
    assert Target("10.0.0.1", 80).authority == "10.0.0.1:80"


# ---------------------------------------------------------------- config validation


def base() -> dict[str, Any]:
    return {
        "upstreams": {"app": {"targets": ["127.0.0.1:9000"]}},
        "routes": [{"path_prefix": "/", "upstream": "app"}],
    }


def test_valid_config_parses() -> None:
    cfg = parse_config(base())
    assert cfg.upstreams["app"].targets == (Target("127.0.0.1", 9000),)
    assert cfg.router.match(None, "/x") is not None


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda c: c["routes"][0].update(upstream="nope"), "routes[0].upstream: unknown upstream"),
        (lambda c: c["routes"][0].update(path_prefx="/"), "routes[0]: unknown key"),
        (lambda c: c["routes"][0].update(path_prefix="api"), "routes[0].path_prefix"),
        (lambda c: c["routes"][0].update(host="a.*.com"), "routes[0].host: wildcard"),
        (lambda c: c["routes"][0].update(strip_prefix="yes"), "routes[0].strip_prefix"),
        (lambda c: c["upstreams"]["app"].update(targets=[]), "upstreams.app.targets"),
        (lambda c: c["upstreams"]["app"].update(targets=["nohost"]), "upstreams.app.targets[0]"),
        (lambda c: c.update(routes=[]), "routes: must be a non-empty list"),
        (lambda c: c.update(upstreams={}), "at least one upstream"),
        (lambda c: c.update(extra=1), "config: unknown key"),
    ],
)
def test_invalid_configs_point_at_the_problem(mutate: Any, message: str) -> None:
    cfg = base()
    mutate(cfg)
    with pytest.raises(ConfigError, match=message.replace("[", r"\[").replace("]", r"\]")):
        parse_config(cfg)


def test_non_mapping_config_is_rejected() -> None:
    with pytest.raises(ConfigError, match="config: must be a mapping"):
        parse_config(["not", "a", "mapping"])
