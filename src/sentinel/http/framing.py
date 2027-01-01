"""Reject requests whose body framing two HTTP parsers could read differently.

Request smuggling needs two parsers (this gateway and an upstream) to disagree
on where a request ends. h11 already refuses most ambiguous framing: repeated or
unknown Transfer-Encoding (501), differing Content-Length values, signs or hex
in Content-Length, whitespace before the colon, control characters. Two cases
it accepts are refused here, following RFC 9112 section 6.1:

* Content-Length *and* Transfer-Encoding. h11 uses chunked, as the RFC says,
  but an upstream that trusts Content-Length would split the stream elsewhere:
  the classic CL.TE / TE.CL desync. Rejecting is simpler to reason about than
  repairing, and the RFC allows it (the connection is closed afterwards).
* Transfer-Encoding in an HTTP/1.0 request, which the RFC says to treat as
  faulty framing.
"""

from __future__ import annotations

import h11


class AmbiguousFramingError(Exception):
    status_code = 400


def check_framing(request: h11.Request) -> None:
    names = {name for name, _ in request.headers}
    if b"transfer-encoding" in names and b"content-length" in names:
        raise AmbiguousFramingError("both Content-Length and Transfer-Encoding")
    if b"transfer-encoding" in names and request.http_version == b"1.0":
        raise AmbiguousFramingError("Transfer-Encoding in an HTTP/1.0 request")
