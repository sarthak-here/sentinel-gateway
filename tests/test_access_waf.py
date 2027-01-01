"""IP allow/deny lists, the policy client IP, and the WAF rules."""

import ipaddress
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
import pytest

from sentinel.access import AccessRules, parse_ip, policy_ip
from sentinel.config import Settings
from sentinel.gateway_config import ConfigError, ConfigHolder, parse_config
from sentinel.http.proxy import HttpProxy
from sentinel.server import Server
from sentinel.waf import WafRule, WafSettings, inspect, normalize
from tests.fakes import FakeUpstream


def nets(*cidrs: str) -> tuple[Any, ...]:
    return tuple(ipaddress.ip_network(c) for c in cidrs)


# ------------------------------------------------------------------ access


def test_deny_wins_over_allow() -> None:
    rules = AccessRules(allow=nets("10.0.0.0/8"), deny=nets("10.6.6.0/24"))
    assert rules.permits(parse_ip("10.1.2.3"))
    assert not rules.permits(parse_ip("10.6.6.6"))
    assert not rules.permits(parse_ip("192.0.2.1"))  # allow list: only these


def test_deny_only_lets_everyone_else_in() -> None:
    rules = AccessRules(deny=nets("198.51.100.0/24", "2001:db8::/32"))
    assert rules.permits(parse_ip("192.0.2.1"))
    assert not rules.permits(parse_ip("198.51.100.7"))
    assert not rules.permits(parse_ip("2001:db8::1"))


def test_ipv4_mapped_ipv6_cannot_dodge_a_rule() -> None:
    # A dual-stack socket reports an IPv4 client as ::ffff:198.51.100.7.
    rules = AccessRules(deny=nets("198.51.100.0/24"))
    assert not rules.permits(parse_ip("::ffff:198.51.100.7"))


def test_unparseable_address_only_passes_without_rules() -> None:
    assert AccessRules().permits(None)
    assert not AccessRules(deny=nets("10.0.0.0/8")).permits(None)


def test_policy_ip_trusts_only_the_last_forwarded_hop() -> None:
    headers = [(b"x-forwarded-for", b"6.6.6.6, 203.0.113.9")]  # client wrote 6.6.6.6
    assert policy_ip("10.0.0.2", headers, trust_forwarded=True) == "203.0.113.9"
    assert policy_ip("10.0.0.2", headers, trust_forwarded=False) == "10.0.0.2"
    split = [(b"x-forwarded-for", b"6.6.6.6"), (b"x-forwarded-for", b"203.0.113.9")]
    assert policy_ip("10.0.0.2", split, trust_forwarded=True) == "203.0.113.9"
    junk = [(b"x-forwarded-for", b"not-an-ip")]
    assert policy_ip("10.0.0.2", junk, trust_forwarded=True) == "10.0.0.2"


# --------------------------------------------------------------------- WAF

WAF = WafSettings()


@pytest.mark.parametrize(
    ("target", "rule"),
    [
        (b"/static/..%2f..%2fetc/passwd", "traversal"),
        (b"/static/%252e%252e%252f%252e%252e%252fetc/passwd", "traversal"),  # double-encoded
        (b"/static/..%5c..%5cwindows", "traversal"),
        (b"/files/a%00.txt", "control-chars"),
        (b"/search?q=1%00", "nul-byte-query"),
        (b"/items?id=1+UNION+SELECT+password+FROM+users", "sqli"),
        (b"/items?id=1%20union%20all%20select%201", "sqli"),
        (b"/login?user=admin'+or+'1'='1", "sqli"),
        (b"/x?id=1;DROP TABLE users", "sqli"),
        (b"/x?id=1+and+sleep(5)", "sqli"),
        (b"/x?q=%3Cscript%3Ealert(1)%3C/script%3E", "xss"),
        (b"/x?next=javascript:alert(1)", "xss"),
        (b"/x?q=<img+src=x+onerror=alert(1)>", "xss"),
    ],
)
def test_builtin_rules_block(target: bytes, rule: str) -> None:
    verdict = inspect(WAF, target, [])
    assert (verdict.status, verdict.rule) == (403, rule)


@pytest.mark.parametrize(
    "target",
    [
        b"/search?q=how+to+select+a+union+rep",
        b"/books?author=O%27Reilly",
        b"/search?q=drop+the+table+tennis",
        b"/items?sort=created_at&order=desc&page=2",
        b"/x?q=the+script+of+the+play",
        b"/files/report..final.pdf",
    ],
)
def test_ordinary_requests_pass(target: bytes) -> None:
    verdict = inspect(WAF, target, [(b"user-agent", b"Mozilla/5.0")])
    assert verdict.status == 0, verdict


def test_scanner_user_agent() -> None:
    assert inspect(WAF, b"/", [(b"user-agent", b"sqlmap/1.8#stable")]).rule == "scanner"


def test_uri_length_cap() -> None:
    assert inspect(WafSettings(max_uri_length=100), b"/" + b"a" * 100, []).status == 414


def test_log_mode_reports_but_allows() -> None:
    verdict = inspect(WafSettings(mode="log"), b"/x?id=1+union+select+1", [])
    assert verdict.status == 0
    assert verdict.logged == ("sqli",)


def test_disable_and_custom_rules() -> None:
    custom = WafRule("no-wp", "path", re.compile(r"^/wp-(admin|login)"))
    settings = WafSettings(disable=frozenset({"sqli"}), rules=(custom,))
    assert inspect(settings, b"/x?id=1+union+select+1", []).status == 0
    assert inspect(settings, b"/wp-login.php", []).rule == "no-wp"


def test_normalize_decodes_until_stable() -> None:
    assert normalize("%25252E") == "."
    assert normalize("A+B") == "a b"


# ------------------------------------------------------------ through the gateway


@asynccontextmanager
async def gateway(
    doc: dict[str, Any], **settings: Any
) -> AsyncIterator[tuple[httpx.AsyncClient, FakeUpstream]]:
    async with FakeUpstream() as app:
        raw = {"upstreams": {"app": {"targets": [f"127.0.0.1:{app.port}"]}}, **doc}
        proxy = Server(HttpProxy(Settings(**settings), ConfigHolder(parse_config(raw))))
        await proxy.start()
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{proxy.port}") as client:
            yield client, app
        await proxy.shutdown()


async def test_global_deny_blocks_before_routing() -> None:
    doc = {"access": {"deny": ["127.0.0.0/8"]}, "routes": [{"upstream": "app"}]}
    async with gateway(doc) as (client, app):
        assert (await client.get("/anything")).status_code == 403
        assert not app.seen


async def test_route_allow_list() -> None:
    doc = {
        "routes": [
            {"path_prefix": "/admin", "upstream": "app", "access": {"allow": ["10.0.0.0/8"]}},
            {"path_prefix": "/", "upstream": "app"},
        ]
    }
    async with gateway(doc) as (client, app):
        assert (await client.get("/admin/users")).status_code == 403
        assert (await client.get("/public")).status_code == 200
        assert [s.target for s in app.seen] == ["/public"]


async def test_rules_see_the_trusted_proxy_client_ip() -> None:
    doc = {
        "routes": [
            {
                "path_prefix": "/admin",
                "upstream": "app",
                "access": {"allow": ["203.0.113.0/24"]},
                "rate_limit": {"limit": 1, "window": 60},
            }
        ]
    }
    async with gateway(doc, trust_forwarded=True) as (client, app):
        office = {"X-Forwarded-For": "203.0.113.9"}
        assert (await client.get("/admin", headers=office)).status_code == 200
        spoofed = {"X-Forwarded-For": "203.0.113.9, 198.51.100.1"}  # first hop is a lie
        assert (await client.get("/admin", headers=spoofed)).status_code == 403
        # IP rate limits use the same address: another office IP has its own bucket.
        other = {"X-Forwarded-For": "203.0.113.10"}
        assert (await client.get("/admin", headers=other)).status_code == 200
        assert (await client.get("/admin", headers=office)).status_code == 429
        # The upstream still sees the real peer appended to the chain.
        assert app.seen[0].headers["x-forwarded-for"] == "203.0.113.9, 127.0.0.1"


async def test_waf_blocks_what_routing_would_let_through() -> None:
    # %252e%252e is not a dot-segment to the router (it decodes to %2e%2e once),
    # but an upstream that decodes twice would walk up the tree.
    doc = {"waf": {}, "routes": [{"upstream": "app"}]}
    async with gateway(doc) as (client, app):
        request = client.build_request("GET", "/static")
        request.extensions["target"] = b"/static/%252e%252e/%252e%252e/etc/passwd"
        assert (await client.send(request)).status_code == 403
        assert (await client.get("/items", params={"id": "1 UNION SELECT 1"})).status_code == 403
        assert (await client.get("/items", params={"q": "union rep"})).status_code == 200
        assert [s.target for s in app.seen] == ["/items?q=union+rep"]


@pytest.mark.parametrize(
    ("doc", "message"),
    [
        ({"access": {}}, "allow and/or deny"),
        ({"access": {"allow": ["10.0.0.1/8"]}}, "host bits"),
        ({"access": {"deny": ["not-an-ip"]}}, "deny"),
        ({"waf": {"mode": "monitor"}}, "mode"),
        ({"waf": {"disable": ["nope"]}}, "disable"),
        ({"waf": {"rules": [{"id": "sqli", "target": "path", "pattern": "x"}]}}, "id"),
        ({"waf": {"rules": [{"id": "r", "target": "cookie", "pattern": "x"}]}}, "target"),
        ({"waf": {"rules": [{"id": "r", "target": "path", "pattern": "("}]}}, "pattern"),
    ],
)
def test_invalid_config(doc: dict[str, Any], message: str) -> None:
    raw = {"upstreams": {"app": {"targets": ["127.0.0.1:1"]}}, "routes": [{"upstream": "app"}]}
    with pytest.raises(ConfigError, match=message):
        parse_config({**raw, **doc})
