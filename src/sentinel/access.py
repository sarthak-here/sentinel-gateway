"""IP allow/deny lists, and which IP the rules (and IP rate limits) look at."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
Address = ipaddress.IPv4Address | ipaddress.IPv6Address


def parse_ip(text: str) -> Address | None:
    try:
        address = ipaddress.ip_address(text.strip().split("%", 1)[0])  # drop IPv6 zone
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        # Dual-stack sockets report IPv4 clients as ::ffff:a.b.c.d; without this a
        # rule for 203.0.113.0/24 would never match them.
        return address.ipv4_mapped
    return address


@dataclass(frozen=True, slots=True)
class AccessRules:
    """Deny wins. A non-empty allow list means "only these"."""

    allow: tuple[Network, ...] = ()
    deny: tuple[Network, ...] = ()

    def permits(self, address: Address | None) -> bool:
        if address is None:  # unparseable peer: only acceptable if nothing is restricted
            return not self.allow and not self.deny
        if any(address in net for net in self.deny):
            return False
        return not self.allow or any(address in net for net in self.allow)


def policy_ip(peer: str, headers: Iterable[tuple[bytes, bytes]], trust_forwarded: bool) -> str:
    """The client IP that access rules and IP rate limits apply to.

    Behind a trusted proxy (a load balancer) the peer is the proxy itself, so
    use the last X-Forwarded-For entry: the one the trusted proxy appended.
    Earlier entries were written by the client and prove nothing.
    """
    if trust_forwarded:
        chain = b",".join(v for n, v in headers if n == b"x-forwarded-for").decode("latin-1")
        hops = [hop.strip() for hop in chain.split(",") if hop.strip()]
        if hops and parse_ip(hops[-1]) is not None:
            return hops[-1]
    return peer
