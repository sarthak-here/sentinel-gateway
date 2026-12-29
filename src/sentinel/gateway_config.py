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

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from sentinel.config import parse_address
from sentinel.routing import Route, Router, Target, Upstream


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class GatewayConfig:
    upstreams: Mapping[str, Upstream]
    routes: tuple[Route, ...]
    router: Router = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "router", Router(self.routes))

    @classmethod
    def single(cls, host: str, port: int) -> GatewayConfig:
        """Everything goes to one target (what ``--upstream HOST:PORT`` means)."""
        upstream = Upstream("default", (Target(host, port),))
        return cls({"default": upstream}, (Route(upstream="default"),))


class ConfigHolder:
    """Holds the current config. Requests read ``current`` once and keep that
    snapshot for their whole lifetime."""

    def __init__(self, config: GatewayConfig) -> None:
        self._current = config

    @property
    def current(self) -> GatewayConfig:
        return self._current


# ---------------------------------------------------------------- loading


def load_config(path: str | Path) -> GatewayConfig:
    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from None
    return parse_config(raw)


def parse_config(raw: Any) -> GatewayConfig:
    doc = _mapping(raw, "config")
    _no_unknown_keys(doc, {"upstreams", "routes"}, "config")
    upstreams = {
        name: _parse_upstream(name, spec)
        for name, spec in _mapping(doc.get("upstreams"), "upstreams").items()
    }
    if not upstreams:
        raise ConfigError("upstreams: at least one upstream is required")
    raw_routes = doc.get("routes")
    if not isinstance(raw_routes, list) or not raw_routes:
        raise ConfigError("routes: must be a non-empty list")
    routes = tuple(_parse_route(i, spec, upstreams) for i, spec in enumerate(raw_routes))
    return GatewayConfig(upstreams, routes)


def _parse_upstream(name: Any, spec: Any) -> Upstream:
    where = f"upstreams.{name}"
    if not isinstance(name, str) or not name:
        raise ConfigError(f"{where}: name must be a non-empty string")
    spec = _mapping(spec, where)
    _no_unknown_keys(spec, {"targets"}, where)
    raw_targets = spec.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise ConfigError(f"{where}.targets: must be a non-empty list of HOST:PORT")
    targets = []
    for i, value in enumerate(raw_targets):
        try:
            targets.append(Target(*parse_address(str(value))))
        except ValueError as exc:
            raise ConfigError(f"{where}.targets[{i}]: {exc}") from None
    return Upstream(name, tuple(targets))


def _parse_route(index: int, spec: Any, upstreams: Mapping[str, Upstream]) -> Route:
    where = f"routes[{index}]"
    spec = _mapping(spec, where)
    _no_unknown_keys(spec, {"upstream", "path_prefix", "host", "strip_prefix"}, where)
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
    return Route(upstream=upstream, path_prefix=prefix, host=host, strip_prefix=strip)


def _mapping(value: Any, where: str) -> dict[Any, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: must be a mapping")
    return value


def _no_unknown_keys(spec: dict[Any, Any], allowed: set[str], where: str) -> None:
    unknown = set(spec) - allowed
    if unknown:  # catches typos such as "path_prefx" instead of silently ignoring them
        raise ConfigError(f"{where}: unknown key(s) {sorted(map(str, unknown))}")
