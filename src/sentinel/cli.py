"""Command-line entry point: ``sentinel --listen 0.0.0.0:8080 --upstream 127.0.0.1:9000``."""

from __future__ import annotations

import argparse
import logging

from sentinel import runtime
from sentinel.config import Settings, parse_address
from sentinel.http.proxy import HttpProxy
from sentinel.proxy import TcpProxy
from sentinel.server import Handler, Server


def build_parser() -> argparse.ArgumentParser:
    d = Settings()
    p = argparse.ArgumentParser(prog="sentinel", description=__doc__)
    p.add_argument("--listen", default=f"{d.listen_host}:{d.listen_port}", help="HOST:PORT")
    p.add_argument("--upstream", default=f"{d.upstream_host}:{d.upstream_port}", help="HOST:PORT")
    p.add_argument("--mode", choices=["http", "tcp"], default=d.mode, help="L7 HTTP or L4 TCP")
    p.add_argument("--connect-timeout", type=float, default=d.connect_timeout)
    p.add_argument("--idle-timeout", type=float, default=d.idle_timeout)
    p.add_argument("--shutdown-grace", type=float, default=d.shutdown_grace)
    p.add_argument("--upstream-timeout", type=float, default=d.upstream_timeout)
    p.add_argument("--max-body-bytes", type=int, default=d.max_body_bytes)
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
    )


async def serve(settings: Settings) -> None:
    handler: Handler = HttpProxy(settings) if settings.mode == "http" else TcpProxy(settings)
    server = Server(
        handler,
        settings.listen_host,
        settings.listen_port,
        shutdown_grace=settings.shutdown_grace,
    )
    await server.start()
    runtime.install_stop_signals(server.request_stop)
    await server.serve()


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        settings = settings_from_args(args)
    except ValueError as exc:
        parser.error(str(exc))
    logging.basicConfig(
        level=args.log_level.upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    runtime.run(serve(settings))
