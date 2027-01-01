"""Header hygiene for a proxy hop.

Hop-by-hop headers describe one TCP connection (client<->proxy or
proxy<->upstream) and must not be forwarded (RFC 9110 section 7.6.1). Framing
is re-declared per hop: h11 has already decoded chunked bodies, so the proxy
states its own framing on each side.
"""

from __future__ import annotations

from collections.abc import Iterable

Headers = list[tuple[bytes, bytes]]

HOP_BY_HOP = frozenset(
    {
        b"connection",
        b"keep-alive",
        b"proxy-connection",
        b"te",
        b"trailer",
        b"transfer-encoding",
        b"upgrade",
        b"proxy-authenticate",
        b"proxy-authorization",
    }
)
FORWARDING = frozenset(
    {b"x-forwarded-for", b"x-forwarded-proto", b"x-forwarded-host", b"forwarded"}
)
VIA = b"1.1 sentinel"
# Remaining deadline in milliseconds, sent upstream so it can give up on work
# nobody will wait for (the idea behind gRPC's grpc-timeout header).
TIMEOUT_HEADER = b"x-request-timeout-ms"


def client_deadline_ms(headers: Iterable[tuple[bytes, bytes]]) -> int | None:
    """A client may ask for a *shorter* deadline; it can never extend the route's."""
    for name, value in headers:
        if name == TIMEOUT_HEADER and value.isdigit():
            return int(value)
    return None


def with_deadline(headers: Headers, remaining: float) -> Headers:
    out = [(n, v) for n, v in headers if n != TIMEOUT_HEADER]
    out.append((TIMEOUT_HEADER, str(max(1, int(remaining * 1000))).encode()))
    return out


def connection_tokens(headers: Iterable[tuple[bytes, bytes]]) -> set[bytes]:
    """Header names listed in Connection are hop-by-hop too (e.g. "Connection: X-Secret")."""
    tokens: set[bytes] = set()
    for name, value in headers:
        if name == b"connection":
            tokens.update(t.strip().lower() for t in value.split(b",") if t.strip())
    return tokens


def strip_hop_by_hop(headers: Iterable[tuple[bytes, bytes]]) -> Headers:
    headers = list(headers)
    drop = HOP_BY_HOP | connection_tokens(headers)
    return [(n, v) for n, v in headers if n not in drop]


def _values(headers: Iterable[tuple[bytes, bytes]], name: bytes) -> list[bytes]:
    return [v for n, v in headers if n == name]


def upstream_request_headers(
    headers: Iterable[tuple[bytes, bytes]],
    *,
    client_ip: str,
    proto: str,
    upstream_authority: str,
    trust_forwarded: bool,
) -> Headers:
    """Headers to send upstream for a request received from a client.

    ``trust_forwarded`` says whether the client is itself a trusted proxy. If
    not, incoming X-Forwarded-* headers are discarded: otherwise any client
    could claim to be any IP and fool IP-based rules or logs downstream.
    """
    original = list(headers)
    chunked = any(n == b"transfer-encoding" for n, _ in original)
    out = [(n, v) for n, v in strip_hop_by_hop(original) if n != b"expect"]

    prior_xff = b", ".join(_values(original, b"x-forwarded-for")) if trust_forwarded else b""
    prior_proto = _values(original, b"x-forwarded-proto") if trust_forwarded else []
    prior_host = _values(original, b"x-forwarded-host") if trust_forwarded else []
    host = _values(original, b"host")
    out = [(n, v) for n, v in out if n not in FORWARDING and n != b"via"]

    ip = client_ip.encode()
    out.append((b"x-forwarded-for", prior_xff + b", " + ip if prior_xff else ip))
    out.append((b"x-forwarded-proto", prior_proto[0] if prior_proto else proto.encode()))
    if prior_host or host:
        out.append((b"x-forwarded-host", (prior_host or host)[0]))
    out.append((b"via", b", ".join([*_values(original, b"via"), VIA])))

    if not host:  # HTTP/1.0 clients may omit Host; HTTP/1.1 upstreams require it
        out.append((b"host", upstream_authority.encode()))
    if chunked:  # body length unknown: re-declare chunked framing for this hop
        # Never send both framings (RFC 9112 6.3: an intermediary must remove
        # Content-Length). Such requests are rejected earlier; this is the backstop.
        out = [(n, v) for n, v in out if n != b"content-length"]
        out.append((b"transfer-encoding", b"chunked"))
    return out


def client_response_headers(headers: Iterable[tuple[bytes, bytes]]) -> Headers:
    """Headers to send to the client for a response received from upstream.

    Framing headers are dropped with the other hop-by-hop headers; h11 then
    picks the framing for the client: Content-Length if present, otherwise
    chunked for HTTP/1.1 clients or close-delimited for HTTP/1.0.
    """
    original = list(headers)
    out = [(n, v) for n, v in strip_hop_by_hop(original) if n != b"via"]
    if any(n == b"transfer-encoding" for n, _ in original):
        # h11 framed the upstream's body as chunked; a Content-Length next to it
        # is a lie about that body and must not reach the client.
        out = [(n, v) for n, v in out if n != b"content-length"]
    out.append((b"via", b", ".join([*_values(original, b"via"), VIA])))
    return out
