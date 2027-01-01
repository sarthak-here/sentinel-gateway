"""Gateway config (routes and upstreams): loading, validation and the live holder.

Example::

    upstreams:
      users:
        targets: ["127.0.0.1:9001"]
      web:
        targets: ["127.0.0.1:9002"]
    routes:
      - host: api.example.com
        path_prefix: /users
        upstream: users
        strip_prefix: true
      - path_prefix: /
        upstream: web
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from sentinel.access import AccessRules
from sentinel.auth.models import JWT_ALGORITHMS, ApiKeySettings, AuthSettings, JwtSettings
from sentinel.balancer import BALANCERS
from sentinel.config import parse_address
from sentinel.ratelimit import RedisSettings
from sentinel.routing import (
    BreakerSettings,
    CorsPolicy,
    HealthSettings,
    PoolSettings,
    RateLimitPolicy,
    RetryPolicy,
    Route,
    Router,
    Target,
    Upstream,
)
from sentinel.waf import BUILTIN_IDS, WafRule, WafSettings

log = logging.getLogger(__name__)


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class GatewayConfig:
    upstreams: Mapping[str, Upstream]
    routes: tuple[Route, ...]
    auth: Mapping[str, AuthSettings] = field(default_factory=dict)
    security_headers: bool = True
    redis: RedisSettings | None = None
    access: AccessRules | None = None  # global IP rules, before routing
    waf: WafSettings | None = None
    router: Router = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "router", Router(self.routes))

    @classmethod
    def single(cls, host: str, port: int) -> GatewayConfig:
        """Everything goes to one target (what ``--upstream HOST:PORT`` means)."""
        upstream = Upstream("default", (Target(host, port),))
        return cls({"default": upstream}, (Route(upstream="default"),))


class ConfigHolder:
    """Holds the live config and swaps it atomically on reload.

    Requests read ``current`` once and keep that snapshot for their whole
    lifetime, so a reload never changes a request halfway through, and no
    lock is needed: replacing one reference is atomic in the event loop.
    A config that fails validation is rejected and the old one stays live.
    """

    def __init__(self, config: GatewayConfig, path: str | Path | None = None) -> None:
        self._current = config
        self.path = Path(path) if path is not None else None
        self.version = 1
        self._listeners: list[Callable[[GatewayConfig], None]] = []

    @property
    def current(self) -> GatewayConfig:
        return self._current

    def subscribe(self, listener: Callable[[GatewayConfig], None]) -> None:
        self._listeners.append(listener)

    def apply(self, config: GatewayConfig) -> None:
        self._current = config
        self.version += 1
        log.info(
            "config v%d live: %d route(s), %d upstream(s)",
            self.version,
            len(config.routes),
            len(config.upstreams),
        )
        for listener in self._listeners:
            listener(config)

    async def reload(self) -> bool:
        """Re-read the file (in a thread: file I/O must not block the loop)."""
        if self.path is None:
            return False
        try:
            config = await asyncio.to_thread(load_config, self.path)
        except (ConfigError, OSError) as exc:
            log.error("config reload rejected, keeping v%d: %s", self.version, exc)
            return False
        self.apply(config)
        return True


async def watch_config(holder: ConfigHolder, interval: float = 1.0) -> None:
    """Poll the config file and reload when its content changes.

    Polling a content hash works on every OS and ignores touch-only changes.
    An editor's half-written save fails validation and is simply rejected;
    the completed save is picked up on the next poll.
    """
    if holder.path is None:
        return
    path = holder.path

    def fingerprint() -> bytes | None:
        try:
            return hashlib.sha256(path.read_bytes()).digest()
        except OSError:
            return None

    last = await asyncio.to_thread(fingerprint)
    while True:
        await asyncio.sleep(interval)
        current = await asyncio.to_thread(fingerprint)
        if current is not None and current != last:
            last = current
            await holder.reload()


# ---------------------------------------------------------------- loading


def load_config(path: str | Path) -> GatewayConfig:
    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from None
    return parse_config(raw)


def parse_config(raw: Any) -> GatewayConfig:
    doc = _mapping(raw, "config")
    _no_unknown_keys(
        doc,
        {"upstreams", "routes", "auth", "security_headers", "redis", "access", "waf"},
        "config",
    )
    security_headers = doc.get("security_headers", True)
    if not isinstance(security_headers, bool):
        raise ConfigError("security_headers: must be true or false")
    upstreams = {
        name: _parse_upstream(name, spec)
        for name, spec in _mapping(doc.get("upstreams"), "upstreams").items()
    }
    if not upstreams:
        raise ConfigError("upstreams: at least one upstream is required")
    raw_routes = doc.get("routes")
    if not isinstance(raw_routes, list) or not raw_routes:
        raise ConfigError("routes: must be a non-empty list")
    auth = {
        name: _parse_auth(name, spec)
        for name, spec in _mapping(doc.get("auth") or {}, "auth").items()
    }
    routes = tuple(_parse_route(i, spec, upstreams, auth) for i, spec in enumerate(raw_routes))
    redis = _parse_redis(doc["redis"]) if "redis" in doc else None
    for i, route in enumerate(routes):
        if route.rate_limit and route.rate_limit.backend == "redis" and redis is None:
            raise ConfigError(f"routes[{i}].rate_limit: backend redis needs a top-level redis:")
    return GatewayConfig(
        upstreams,
        routes,
        auth,
        security_headers,
        redis,
        access=_parse_access(doc["access"], "access") if "access" in doc else None,
        waf=_parse_waf(doc["waf"]) if "waf" in doc else None,
    )


def _parse_access(raw: Any, where: str) -> AccessRules:
    spec = _mapping(raw, where)
    _no_unknown_keys(spec, {"allow", "deny"}, where)
    lists: dict[str, tuple[Any, ...]] = {}
    for key in ("allow", "deny"):
        entries = spec.get(key, [])
        if not isinstance(entries, list):
            raise ConfigError(f"{where}.{key}: must be a list of IPs or CIDRs")
        nets = []
        for i, entry in enumerate(entries):
            try:
                # strict: "10.0.0.1/8" is almost certainly a typo for 10.0.0.0/8
                nets.append(ipaddress.ip_network(str(entry), strict=True))
            except ValueError as exc:
                raise ConfigError(f"{where}.{key}[{i}]: {exc}") from None
        lists[key] = tuple(nets)
    if not lists["allow"] and not lists["deny"]:
        raise ConfigError(f"{where}: needs allow and/or deny")
    return AccessRules(allow=lists["allow"], deny=lists["deny"])


def _parse_waf(raw: Any) -> WafSettings:
    spec = _mapping({} if raw is None else raw, "waf")
    _no_unknown_keys(spec, {"mode", "max_uri_length", "disable", "rules"}, "waf")
    values: dict[str, Any] = {}
    if "mode" in spec:
        if spec["mode"] not in ("block", "log"):
            raise ConfigError("waf.mode: must be block or log")
        values["mode"] = spec["mode"]
    if "max_uri_length" in spec:
        values["max_uri_length"] = _number(
            spec["max_uri_length"], "waf.max_uri_length", integer=True, minimum=16
        )
    disable = spec.get("disable", [])
    if not isinstance(disable, list) or not set(disable) <= BUILTIN_IDS:
        raise ConfigError(f"waf.disable: ids from {sorted(BUILTIN_IDS)}")
    values["disable"] = frozenset(disable)
    values["rules"] = tuple(
        _parse_waf_rule(entry, f"waf.rules[{i}]") for i, entry in enumerate(spec.get("rules") or [])
    )
    return WafSettings(**values)


def _parse_waf_rule(entry: Any, where: str) -> WafRule:
    rule = _mapping(entry, where)
    _no_unknown_keys(rule, {"id", "target", "pattern", "description"}, where)
    rule_id, target, pattern = rule.get("id"), rule.get("target"), rule.get("pattern")
    if not isinstance(rule_id, str) or not rule_id or rule_id in BUILTIN_IDS:
        raise ConfigError(f"{where}.id: a new, non-empty id")
    header = isinstance(target, str) and target.startswith("header:")
    if not isinstance(target, str) or (
        target not in ("path", "query") and not (header and _HEADER_NAME.fullmatch(target[7:]))
    ):
        raise ConfigError(f"{where}.target: path, query or header:<Name>")
    if not isinstance(pattern, str) or not pattern:
        raise ConfigError(f"{where}.pattern: must be a non-empty regex")
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise ConfigError(f"{where}.pattern: {exc}") from None
    # Inputs are matched lower-cased, header names too.
    return WafRule(rule_id, target.lower(), compiled, str(rule.get("description", "")))


def _parse_redis(raw: Any) -> RedisSettings:
    spec = _mapping({} if raw is None else raw, "redis")
    _no_unknown_keys(spec, set(RedisSettings.__dataclass_fields__), "redis")
    values: dict[str, Any] = {}
    if "url" in spec:
        url = spec["url"]
        if not isinstance(url, str) or urlsplit(url).scheme not in {"redis", "rediss", "unix"}:
            raise ConfigError("redis.url: must be a redis://, rediss:// or unix:// URL")
        values["url"] = url
    if "timeout" in spec:
        values["timeout"] = _number(spec["timeout"], "redis.timeout", integer=False, minimum=0.001)
    if "max_connections" in spec:
        values["max_connections"] = _number(
            spec["max_connections"], "redis.max_connections", integer=True, minimum=1
        )
    if "prefix" in spec:
        if not isinstance(spec["prefix"], str) or not spec["prefix"]:
            raise ConfigError("redis.prefix: must be a non-empty string")
        values["prefix"] = spec["prefix"]
    return RedisSettings(**values)


_LIMIT_ALGORITHMS = frozenset({"token_bucket", "sliding_window"})


def _parse_rate_limit(raw: Any, where: str) -> RateLimitPolicy:
    spec = _mapping(raw, where)
    _no_unknown_keys(spec, set(RateLimitPolicy.__dataclass_fields__), where)
    if "limit" not in spec:
        raise ConfigError(f"{where}.limit: required (requests per window)")
    values: dict[str, Any] = {
        "limit": _number(spec["limit"], f"{where}.limit", integer=True, minimum=1)
    }
    if "window" in spec:
        values["window"] = _number(spec["window"], f"{where}.window", integer=False, minimum=0.001)
    choices = {
        "algorithm": _LIMIT_ALGORITHMS,
        "backend": {"local", "redis"},
        "on_error": {"allow", "deny"},
    }
    for key, allowed in choices.items():
        if key in spec:
            if spec[key] not in allowed:
                raise ConfigError(f"{where}.{key}: must be one of {sorted(allowed)}")
            values[key] = spec[key]
    if "burst" in spec:
        if values.get("algorithm", "token_bucket") != "token_bucket":
            raise ConfigError(f"{where}.burst: only used with algorithm: token_bucket")
        values["burst"] = _number(spec["burst"], f"{where}.burst", integer=True, minimum=1)
    if "key" in spec:
        key = spec["key"]
        header = isinstance(key, str) and key.startswith("header:")
        if key not in ("client_ip", "subject") and not (header and _HEADER_NAME.fullmatch(key[7:])):
            raise ConfigError(f"{where}.key: use client_ip, subject or header:<Name>")
        values["key"] = key
    return RateLimitPolicy(**values)


_SHA256_HEX = re.compile(r"[0-9a-f]{64}")
_HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+")


def _parse_auth(name: Any, spec: Any) -> AuthSettings:
    where = f"auth.{name}"
    if not isinstance(name, str) or not name:
        raise ConfigError(f"{where}: name must be a non-empty string")
    spec = _mapping(spec, where)
    kind = spec.get("type")
    if kind == "api_key":
        return _parse_api_key(spec, where)
    if kind == "jwt":
        return _parse_jwt(spec, where)
    raise ConfigError(f"{where}.type: must be api_key or jwt")


def _parse_jwt(spec: dict[Any, Any], where: str) -> JwtSettings:
    fields = set(JwtSettings.__dataclass_fields__)
    _no_unknown_keys(spec, fields | {"type"}, where)
    for key in ("issuer", "audience"):
        if not isinstance(spec.get(key), str) or not spec[key]:
            raise ConfigError(f"{where}.{key}: required, non-empty string")
    url, path = spec.get("jwks_url"), spec.get("jwks_file")
    if (url is None) == (path is None):
        raise ConfigError(f"{where}: set exactly one of jwks_url or jwks_file")
    if url is not None:
        parts = urlsplit(url) if isinstance(url, str) else None
        local = parts is not None and parts.hostname in {"localhost", "127.0.0.1", "::1"}
        if (
            parts is None
            or not parts.hostname
            or not (parts.scheme == "https" or (parts.scheme == "http" and local))
        ):
            # Keys fetched over plain HTTP can be swapped by anyone on the path,
            # who could then mint tokens for any user.
            raise ConfigError(f"{where}.jwks_url: must be https:// (http only for localhost)")
    if path is not None and (not isinstance(path, str) or not path):
        raise ConfigError(f"{where}.jwks_file: must be a path")
    values: dict[str, Any] = {k: spec[k] for k in ("issuer", "audience") if k in spec}
    values |= {"jwks_url": url, "jwks_file": path}
    if "algorithms" in spec:
        algs = spec["algorithms"]
        if not isinstance(algs, list) or not algs or not set(algs) <= JWT_ALGORITHMS:
            raise ConfigError(
                f"{where}.algorithms: non-empty list from {sorted(JWT_ALGORITHMS)} "
                "(HS* is refused: it enables algorithm-confusion attacks)"
            )
        values["algorithms"] = tuple(algs)
    for key in ("leeway", "cache_ttl", "refresh_min_interval"):
        if key in spec:
            values[key] = _number(spec[key], f"{where}.{key}", integer=False, minimum=0)
    if "forward_token" in spec:
        if not isinstance(spec["forward_token"], bool):
            raise ConfigError(f"{where}.forward_token: must be true or false")
        values["forward_token"] = spec["forward_token"]
    return JwtSettings(**values)


def _parse_api_key(spec: dict[Any, Any], where: str) -> ApiKeySettings:
    _no_unknown_keys(spec, {"type", "header", "keys"}, where)
    header = spec.get("header", "X-API-Key")
    if not isinstance(header, str) or not _HEADER_NAME.fullmatch(header):
        raise ConfigError(f"{where}.header: must be a valid header name")
    if header.lower() in {"host", "content-length", "transfer-encoding", "connection"}:
        raise ConfigError(f"{where}.header: {header!r} cannot carry an API key")
    raw_keys = spec.get("keys")
    if not isinstance(raw_keys, list) or not raw_keys:
        raise ConfigError(f"{where}.keys: must be a non-empty list of {{id, sha256}}")
    keys: dict[str, str] = {}
    ids: set[str] = set()
    for i, raw_entry in enumerate(raw_keys):
        at = f"{where}.keys[{i}]"
        entry = _mapping(raw_entry, at)
        _no_unknown_keys(entry, {"id", "sha256"}, at)
        key_id, digest = entry.get("id"), entry.get("sha256")
        if not isinstance(key_id, str) or not key_id:
            raise ConfigError(f"{at}.id: must be a non-empty string")
        if not isinstance(digest, str) or not _SHA256_HEX.fullmatch(digest.lower()):
            raise ConfigError(
                f"{at}.sha256: must be 64 hex characters (generate with sentinel-keygen)"
            )
        if key_id in ids or digest.lower() in keys:
            raise ConfigError(f"{at}: duplicate key id or hash")
        ids.add(key_id)
        keys[digest.lower()] = key_id
    return ApiKeySettings(header=header, keys=keys)


def _parse_upstream(name: Any, spec: Any) -> Upstream:
    where = f"upstreams.{name}"
    if not isinstance(name, str) or not name:
        raise ConfigError(f"{where}: name must be a non-empty string")
    spec = _mapping(spec, where)
    _no_unknown_keys(
        spec,
        {
            "targets",
            "pool",
            "balancer",
            "hash_key",
            "health_check",
            "retry_budget",
            "circuit_breaker",
            "max_concurrent_requests",
        },
        where,
    )
    raw_targets = spec.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise ConfigError(f"{where}.targets: must be a non-empty list of HOST:PORT")
    targets = []
    for i, value in enumerate(raw_targets):
        try:
            targets.append(Target(*parse_address(str(value))))
        except ValueError as exc:
            raise ConfigError(f"{where}.targets[{i}]: {exc}") from None
    balancer = spec.get("balancer", "round_robin")
    if balancer not in BALANCERS:
        raise ConfigError(f"{where}.balancer: must be one of {sorted(BALANCERS)}")
    hash_key = spec.get("hash_key", "client_ip")
    valid_key = hash_key in ("client_ip", "path") or (
        isinstance(hash_key, str) and hash_key.startswith("header:") and len(hash_key) > 7
    )
    if not valid_key:
        raise ConfigError(f"{where}.hash_key: use client_ip, path or header:<Name>")
    if "hash_key" in spec and balancer != "consistent_hash":
        raise ConfigError(f"{where}.hash_key: only used with balancer: consistent_hash")
    return Upstream(
        name,
        tuple(targets),
        pool=_parse_pool(spec.get("pool"), f"{where}.pool"),
        balancer=balancer,
        hash_key=hash_key,
        health=_parse_health(spec, f"{where}.health_check"),
        retry_budget=(
            _number(spec["retry_budget"], f"{where}.retry_budget", integer=False, minimum=0)
            if "retry_budget" in spec
            else 0.2
        ),
        circuit_breaker=_parse_breaker(spec, f"{where}.circuit_breaker"),
        max_concurrent_requests=(
            _number(
                spec["max_concurrent_requests"],
                f"{where}.max_concurrent_requests",
                integer=True,
                minimum=1,
            )
            if "max_concurrent_requests" in spec
            else None
        ),
    )


def _parse_breaker(upstream_spec: dict[Any, Any], where: str) -> BreakerSettings | None:
    if "circuit_breaker" not in upstream_spec:
        return None
    raw = upstream_spec["circuit_breaker"]
    spec = _mapping({} if raw is None else raw, where)
    _no_unknown_keys(spec, set(BreakerSettings.__dataclass_fields__), where)
    values: dict[str, Any] = {}
    for key in ("failure_threshold", "half_open_requests"):
        if key in spec:
            values[key] = _number(spec[key], f"{where}.{key}", integer=True, minimum=1)
    if "open_seconds" in spec:
        values["open_seconds"] = _number(
            spec["open_seconds"], f"{where}.open_seconds", integer=False, minimum=0.001
        )
    if "failure_statuses" in spec:
        statuses = spec["failure_statuses"]
        if not isinstance(statuses, list) or not all(
            isinstance(s, int) and 500 <= s <= 599 for s in statuses
        ):
            raise ConfigError(f"{where}.failure_statuses: must be a list of 5xx status codes")
        values["failure_statuses"] = tuple(statuses)
    return BreakerSettings(**values)


def _parse_health(upstream_spec: dict[Any, Any], where: str) -> HealthSettings | None:
    if "health_check" not in upstream_spec:
        return None
    raw = upstream_spec["health_check"]
    spec = _mapping({} if raw is None else raw, where)  # "health_check:" alone = defaults
    _no_unknown_keys(spec, set(HealthSettings.__dataclass_fields__), where)
    values: dict[str, Any] = {}
    if "path" in spec:
        if not isinstance(spec["path"], str) or not spec["path"].startswith("/"):
            raise ConfigError(f"{where}.path: must start with '/'")
        values["path"] = spec["path"]
    for key in ("interval", "timeout"):
        if key in spec:
            values[key] = _number(spec[key], f"{where}.{key}", integer=False, minimum=0.01)
    for key in ("healthy_threshold", "unhealthy_threshold"):
        if key in spec:
            values[key] = _number(spec[key], f"{where}.{key}", integer=True, minimum=1)
    return HealthSettings(**values)


def _parse_pool(raw: Any, where: str) -> PoolSettings:
    if raw is None:
        return PoolSettings()
    spec = _mapping(raw, where)
    _no_unknown_keys(spec, set(PoolSettings.__dataclass_fields__), where)
    values: dict[str, Any] = {}
    for key in ("max_connections", "max_idle"):
        if key in spec:
            values[key] = _number(
                spec[key], f"{where}.{key}", integer=True, minimum=0 if key == "max_idle" else 1
            )
    for key in ("idle_timeout", "acquire_timeout"):
        if key in spec:
            values[key] = _number(spec[key], f"{where}.{key}", integer=False, minimum=0.001)
    return PoolSettings(**values)


def _number(value: Any, where: str, *, integer: bool, minimum: float) -> Any:
    ok = isinstance(value, int) if integer else isinstance(value, int | float)
    if isinstance(value, bool) or not ok or value < minimum:
        kind = "an integer" if integer else "a number"
        raise ConfigError(f"{where}: must be {kind} >= {minimum}")
    return value


def _parse_route(
    index: int,
    spec: Any,
    upstreams: Mapping[str, Upstream],
    auth: Mapping[str, AuthSettings],
) -> Route:
    where = f"routes[{index}]"
    spec = _mapping(spec, where)
    _no_unknown_keys(
        spec,
        {
            "upstream",
            "path_prefix",
            "host",
            "strip_prefix",
            "timeout",
            "retries",
            "auth",
            "cors",
            "rate_limit",
            "name",
            "access",
        },
        where,
    )
    provider = spec.get("auth")
    if provider is not None and provider not in auth:
        raise ConfigError(f"{where}.auth: unknown auth provider {provider!r}")
    name = spec.get("name")
    if name is not None and (not isinstance(name, str) or not _ROUTE_NAME.fullmatch(name)):
        raise ConfigError(f"{where}.name: letters, digits, '.', '_' and '-' only")
    rate_limit = (
        _parse_rate_limit(spec["rate_limit"], f"{where}.rate_limit")
        if "rate_limit" in spec
        else None
    )
    if rate_limit is not None and rate_limit.key == "subject" and provider is None:
        raise ConfigError(f"{where}.rate_limit.key: subject needs the route to have auth")
    upstream = spec.get("upstream")
    if upstream not in upstreams:
        raise ConfigError(f"{where}.upstream: unknown upstream {upstream!r}")
    prefix = spec.get("path_prefix", "/")
    if not isinstance(prefix, str) or not prefix.startswith("/"):
        raise ConfigError(f"{where}.path_prefix: must start with '/'")
    host = spec.get("host")
    if host is not None:
        if not isinstance(host, str) or not host:
            raise ConfigError(f"{where}.host: must be a non-empty string")
        host = host.lower().rstrip(".")
        if "*" in host and (not host.startswith("*.") or "*" in host[1:]):
            raise ConfigError(f"{where}.host: wildcard must look like '*.example.com'")
    strip = spec.get("strip_prefix", False)
    if not isinstance(strip, bool):
        raise ConfigError(f"{where}.strip_prefix: must be true or false")
    timeout = spec.get("timeout")
    if timeout is not None:
        timeout = _number(timeout, f"{where}.timeout", integer=False, minimum=0.001)
    return Route(
        upstream=upstream,
        path_prefix=prefix,
        host=host,
        strip_prefix=strip,
        timeout=timeout,
        retries=_parse_retries(spec.get("retries"), f"{where}.retries"),
        auth=provider,
        cors=_parse_cors(spec["cors"], f"{where}.cors") if "cors" in spec else None,
        rate_limit=rate_limit,
        name=name,
        access=_parse_access(spec["access"], f"{where}.access") if "access" in spec else None,
    )


_ROUTE_NAME = re.compile(r"[A-Za-z0-9._-]{1,64}")
_ORIGIN = re.compile(r"https?://[a-z0-9.-]+(:\d{1,5})?")
_METHOD = re.compile(r"[A-Z]+")


def _string_list(spec: dict[Any, Any], key: str, where: str, pattern: re.Pattern[str]) -> Any:
    values = spec[key]
    if not isinstance(values, list) or not all(
        isinstance(v, str) and pattern.fullmatch(v) for v in values
    ):
        raise ConfigError(f"{where}.{key}: invalid list entry")
    return tuple(values)


def _parse_cors(raw: Any, where: str) -> CorsPolicy:
    spec = _mapping(raw, where)
    _no_unknown_keys(spec, set(CorsPolicy.__dataclass_fields__), where)
    if "allow_origins" not in spec:
        raise ConfigError(f"{where}.allow_origins: required (list of origins, or ['*'])")
    any_origin = spec["allow_origins"] == ["*"]
    values: dict[str, Any] = {
        "allow_origins": ("*",)
        if any_origin
        else _string_list(spec, "allow_origins", where, _ORIGIN)
    }
    if not values["allow_origins"]:
        raise ConfigError(f"{where}.allow_origins: must not be empty")
    if "allow_methods" in spec:
        values["allow_methods"] = _string_list(spec, "allow_methods", where, _METHOD)
    for key in ("allow_headers", "expose_headers"):
        if key in spec:
            names = spec[key]
            star = key == "allow_headers" and names == ["*"]
            values[key] = (
                ("*",)
                if star
                else tuple(h.lower() for h in _string_list(spec, key, where, _HEADER_NAME))
            )
    if "allow_credentials" in spec:
        if not isinstance(spec["allow_credentials"], bool):
            raise ConfigError(f"{where}.allow_credentials: must be true or false")
        values["allow_credentials"] = spec["allow_credentials"]
    if values.get("allow_credentials") and (any_origin or values.get("allow_headers") == ("*",)):
        # Browsers refuse "*" with credentials, and reflecting any origin with
        # credentials would let every website read your users' data.
        raise ConfigError(f"{where}: allow_credentials cannot be combined with '*'")
    if "max_age" in spec:
        values["max_age"] = _number(spec["max_age"], f"{where}.max_age", integer=True, minimum=0)
    return CorsPolicy(**values)


def _parse_retries(raw: Any, where: str) -> RetryPolicy:
    if raw is None:
        return RetryPolicy()
    spec = _mapping(raw, where)
    _no_unknown_keys(spec, set(RetryPolicy.__dataclass_fields__), where)
    values: dict[str, Any] = {}
    if "attempts" in spec:
        values["attempts"] = _number(spec["attempts"], f"{where}.attempts", integer=True, minimum=0)
    for key in ("per_try_timeout", "backoff_base", "backoff_max"):
        if key in spec:
            values[key] = _number(spec[key], f"{where}.{key}", integer=False, minimum=0.001)
    if "on_status" in spec:
        statuses = spec["on_status"]
        if not isinstance(statuses, list) or not all(
            isinstance(s, int) and 500 <= s <= 599 for s in statuses
        ):
            raise ConfigError(f"{where}.on_status: must be a list of 5xx status codes")
        values["on_status"] = tuple(statuses)
    return RetryPolicy(**values)


def _mapping(value: Any, where: str) -> dict[Any, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: must be a mapping")
    return value


def _no_unknown_keys(spec: dict[Any, Any], allowed: set[str], where: str) -> None:
    unknown = set(spec) - allowed
    if unknown:  # catches typos such as "path_prefx" instead of silently ignoring them
        raise ConfigError(f"{where}: unknown key(s) {sorted(map(str, unknown))}")
