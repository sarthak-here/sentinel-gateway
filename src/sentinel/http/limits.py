"""Request size limits.

Header size is enforced by h11 itself via ``max_incomplete_event_size``
(it raises RemoteProtocolError with ``error_status_hint=431``). Body size is
enforced here, both up front (declared Content-Length) and while streaming
(chunked bodies have no declared length).
"""

from __future__ import annotations

from collections.abc import Iterable


class BodyTooLargeError(Exception):
    status_code = 413


def declared_length(headers: Iterable[tuple[bytes, bytes]]) -> int | None:
    for name, value in headers:
        if name.lower() == b"content-length":
            return int(value)  # h11 has already validated the format
    return None


def check_declared_length(headers: Iterable[tuple[bytes, bytes]], max_body: int) -> None:
    """Reject early, before any byte is forwarded upstream."""
    length = declared_length(headers)
    if length is not None and length > max_body:
        raise BodyTooLargeError(f"declared body of {length} bytes exceeds {max_body}")


class BodyCounter:
    """Counts streamed body bytes and raises once the limit is crossed."""

    __slots__ = ("limit", "seen")

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.seen = 0

    def add(self, n: int) -> None:
        self.seen += n
        if self.seen > self.limit:
            raise BodyTooLargeError(f"body exceeded {self.limit} bytes")
