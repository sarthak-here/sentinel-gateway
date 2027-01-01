"""Command-line entry point: ``sentinel --listen 0.0.0.0:8080 --upstream 127.0.0.1:9000``."""

from __future__ import annotations

import argparse
import asyncio
import logging

from sentinel import runtime
from sentinel.config import Settings, parse_address
from sentinel.gateway_config import ConfigHolder, GatewayConfig, load_config, watch_config
from sentinel.http.proxy import HttpProxy
from sentinel.proxy import TcpProxy
from sentinel.server import Handler, Server


def build_parser() -> argparse.ArgumentParser:
    d = Settings()
    p = argparse.ArgumentParser(prog="sentinel", description=__doc__)
    p.add_argument("--listen", default=f"{d.listen_host}:{d.listen_port}", help="HOST:PORT")
    target = p.add_mutually_exclusive_group()
    target.add_argument(
        "--upstream", default=f"{d.upstream_host}:{d.upstream_port}", help="single HOST:PORT"
    )
    target.add_argument("--config", help="YAML file with routes and upstreams (HTTP mode)")
    p.add_argument("--mode", choices=["http", "tcp"], default=d.mode, help="L7 HTTP or L4 TCP")
    p.add_argument("--connect-timeout", type=float, default=d.connect_timeout)
    p.add_argument("--idle-timeout", type=float, default=d.idle_timeout)
    p.add_argument("--shutdown-grace", type=float, default=d.shutdown_grace)
    p.add_argument("--upstream-timeout", type=float, default=d.upstream_timeout)
    p.add_argument("--max-body-bytes", type=int, default=d.max_body_bytes)
    p.add_argument(
        "--header-timeout",
        type=float,
        default=d.header_timeout,
        help="seconds to receive a whole request head (slowloris guard)",
    )
    p.add_argument(
        "--max-connections-per-ip",
        type=int,
        default=d.max_connections_per_ip,
        help="0 = unlimited (use 0 or a high value behind a load balancer)",
    )
    p.add_argument(
        "--trust-forwarded",
        action="store_true",
        help="keep incoming X-Forwarded-* (only if all clients are trusted proxies)",
    )
    p.add_argument("--log-level", default="INFO")
    return p


def settings_from_args(args: argparse.Namespace) -> Settings:
    listen_host, listen_port = parse_address(args.listen)
    upstream_host, upstream_port = parse_address(args.upstream)
    return Settings(
        listen_host=listen_host,
        listen_port=listen_port,
        upstream_host=upstream_host,
        upstream_port=upstream_port,
        connect_timeout=args.connect_timeout,
        idle_timeout=args.idle_timeout,
        shutdown_grace=args.shutdown_grace,
        mode=args.mode,
        upstream_timeout=args.upstream_timeout,
        max_body_bytes=args.max_body_bytes,
        header_timeout=args.header_timeout,
        max_connections_per_ip=args.max_connections_per_ip,
        trust_forwarded=args.trust_forwarded,
    )


async def serve(settings: Settings, config: GatewayConfig, config_path: str | None) -> None:
    holder = ConfigHolder(config, config_path)
    handler: Handler = (
        HttpProxy(settings, holder) if settings.mode == "http" else TcpProxy(settings)
    )
    server = Server(
        handler,
        settings.listen_host,
        settings.listen_port,
        shutdown_grace=settings.shutdown_grace,
    )
    await server.start()
    runtime.install_stop_signals(server.request_stop)
    async with asyncio.TaskGroup() as tg:
        if config_path:
            watcher = tg.create_task(watch_config(holder))
            runtime.install_reload_signal(lambda: tg.create_task(holder.reload()))
        await server.serve()
        if config_path:
            watcher.cancel()


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        settings = settings_from_args(args)
        if args.config:
            if settings.mode != "http":
                parser.error("--config needs --mode http")
            config = load_config(args.config)
        else:
            config = GatewayConfig.single(settings.upstream_host, settings.upstream_port)
    except (ValueError, OSError) as exc:  # ConfigError is a ValueError
        parser.error(str(exc))
    logging.basicConfig(
        level=args.log_level.upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    runtime.run(serve(settings, config, args.config))
