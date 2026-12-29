"""Active health checks: probe each target over HTTP on a fixed interval."""

from __future__ import annotations

import asyncio
import contextlib

from sentinel.routing import HealthSettings, Target


async def probe(target: Target, settings: HealthSettings) -> bool:
    """GET the health path on a fresh connection; 2xx/3xx within the timeout passes.

    A fresh connection (not the pool) tests that the target accepts new
    connections, and a probe never competes with real requests for pool slots.
    """
    writer: asyncio.StreamWriter | None = None
    try:
        async with asyncio.timeout(settings.timeout):
            reader, writer = await asyncio.open_connection(target.host, target.port)
            writer.write(
                f"GET {settings.path} HTTP/1.1\r\nHost: {target.authority}\r\n"
                "User-Agent: sentinel-health\r\nConnection: close\r\n\r\n".encode()
            )
            await writer.drain()
            status_line = await reader.readline()
    except (OSError, TimeoutError):
        return False
    finally:
        if writer is not None:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()
    parts = status_line.split(b" ", 2)
    return (
        len(parts) >= 2
        and parts[0].startswith(b"HTTP/1.")
        and parts[1].isdigit()
        and 200 <= int(parts[1]) < 400
    )
