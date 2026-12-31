"""Security response headers added at the edge, so every upstream gets them."""

from __future__ import annotations

Headers = list[tuple[bytes, bytes]]

# Added only when the upstream did not set its own value.
DEFAULTS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),  # no MIME sniffing (stops some XSS)
    (b"x-frame-options", b"DENY"),  # no framing (clickjacking)
    (b"referrer-policy", b"no-referrer"),  # do not leak URLs to other sites
)
# Removed: they tell attackers which software (and version) to target.
FINGERPRINT = frozenset({b"server", b"x-powered-by", b"x-aspnet-version"})
# Strict-Transport-Security is only meaningful over TLS: added with TLS support.


def secure_response_headers(headers: Headers) -> Headers:
    out = [(n, v) for n, v in headers if n not in FINGERPRINT]
    present = {n for n, _ in out}
    out.extend((n, v) for n, v in DEFAULTS if n not in present)
    return out
