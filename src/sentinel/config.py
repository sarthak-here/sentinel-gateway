"""Runtime settings."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Settings:
    listen_host: str = "127.0.0.1"
    listen_port: int = 8080
    upstream_host: str = "127.0.0.1"
    upstream_port: int = 9000
    connect_timeout: float = 5.0
    idle_timeout: float = 60.0
    shutdown_grace: float = 10.0
    buffer_size: int = 64 * 1024
    # HTTP
    mode: str = "http"  # "http" (L7) or "tcp" (L4)
    upstream_timeout: float = 30.0  # default per-request deadline (routes can override)
    keepalive_timeout: float = 15.0  # idle time allowed between requests on a connection
    header_timeout: float = 10.0  # whole request head, from its first byte (slowloris)
    # Concurrent connections per client IP (0 = unlimited). Behind a load
    # balancer every client shares its IP: raise or disable it there.
    max_connections_per_ip: int = 256
    max_header_bytes: int = 16 * 1024
    max_body_bytes: int = 10 * 1024 * 1024
    # Only enable when every client is a trusted proxy (e.g. behind a cloud LB);
    # otherwise clients can forge X-Forwarded-For.
    trust_forwarded: bool = False


def parse_address(value: str) -> tuple[str, int]:
    """Parse ``host:port`` (or ``[v6]:port``) into a tuple."""
    host, sep, port = value.rpartition(":")
    if not sep or not host or not port.isdigit():
        raise ValueError(f"expected HOST:PORT, got {value!r}")
    number = int(port)
    if not 0 <= number <= 65535:
        raise ValueError(f"port out of range: {number}")
    return host.strip("[]"), number
