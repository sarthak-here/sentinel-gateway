"""Event loop selection: uvloop on Linux/macOS, the stdlib loop elsewhere."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import signal
from collections.abc import Callable, Coroutine
from typing import Any

log = logging.getLogger(__name__)


def loop_factory() -> Callable[[], asyncio.AbstractEventLoop] | None:
    """Return uvloop's loop factory if it is installed, otherwise None (stdlib default)."""
    try:
        import uvloop  # noqa: PLC0415
    except ImportError:
        return None
    factory: Callable[[], asyncio.AbstractEventLoop] = uvloop.new_event_loop
    return factory


def install_stop_signals(stop: Callable[[], None]) -> None:
    """Call ``stop`` on SIGINT/SIGTERM where the loop supports signal handlers.

    On Windows this is unsupported; Ctrl+C then cancels the main task instead,
    and ``Server.serve()`` still shuts down gracefully in its ``finally`` block.
    """
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(sig, stop)


def install_reload_signal(reload: Callable[[], object]) -> None:
    """Call ``reload`` on SIGHUP (the Unix convention for "re-read your config").

    Windows has no SIGHUP; there the file watcher alone picks up changes.
    """
    sighup = getattr(signal, "SIGHUP", None)
    if sighup is None:
        return
    with contextlib.suppress(NotImplementedError, RuntimeError):
        asyncio.get_running_loop().add_signal_handler(sighup, reload)


def run(main: Coroutine[Any, Any, None]) -> None:
    factory = loop_factory()
    log.info("event loop: %s", "uvloop" if factory else "asyncio default")
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(main, loop_factory=factory)
