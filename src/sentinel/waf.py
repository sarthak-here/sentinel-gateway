"""A small request filter (WAF) in front of every route.

Regex rules are a speed bump, not the fix: parameterised queries stop SQL
injection, output encoding stops XSS. What this layer does well is drop the
noise of automated scanners before it reaches (and fills the logs of) every
upstream, and give you a place to block a known-bad pattern during an
incident. ``mode: log`` lets a new rule run in production without blocking.

Inputs are percent-decoded until stable (at most three rounds), so double
encoding (``%252e`` -> ``%2e`` -> ``.``) does not slip past, and lower-cased.
The URI is capped in length first, which also bounds the regex work.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import unquote_plus

log = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class WafRule:
    id: str
    target: str  # path | query | header:<name>
    pattern: re.Pattern[str]
    description: str = ""


BUILTIN_RULES: tuple[WafRule, ...] = (
    WafRule(
        "traversal", "path", re.compile(r"\.\.[\\/]|[\\/]\.\.(?:$|[\\/])"), "../ after decoding"
    ),
    WafRule("control-chars", "path", re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]"), "in the path"),
    WafRule("nul-byte-query", "query", re.compile(r"\x00"), "NUL in query"),
    WafRule(
        "sqli",
        "query",
        re.compile(
            r"\bunion\b[\s(]+(?:all\s+)?select\b"
            r"|'\s*or\s+'?\d+'?\s*=\s*'?\d+"
            r"|;\s*(?:drop|truncate)\s+table\b"
            r"|\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d"
        ),
        "common SQL injection probes",
    ),
    WafRule(
        "xss",
        "query",
        re.compile(r"<\s*script\b|javascript\s*:|\bon(?:error|load)\s*="),
        "common XSS probes",
    ),
    WafRule(
        "scanner",
        "header:user-agent",
        re.compile(r"sqlmap|nikto|nmap scripting engine|masscan|zgrab"),
        "known scanner user agents",
    ),
)
BUILTIN_IDS = frozenset(rule.id for rule in BUILTIN_RULES)


@dataclass(frozen=True, slots=True)
class WafSettings:
    mode: str = "block"  # block (403) | log (allow, but log the match)
    max_uri_length: int = 8192  # 414 beyond this
    disable: frozenset[str] = frozenset()  # built-in rule ids to turn off
    rules: tuple[WafRule, ...] = ()  # custom rules, checked after the built-ins

    @property
    def active_rules(self) -> tuple[WafRule, ...]:
        builtin = tuple(r for r in BUILTIN_RULES if r.id not in self.disable)
        return builtin + self.rules


@dataclass(frozen=True, slots=True)
class WafVerdict:
    status: int  # 0 = pass
    rule: str = ""
    detail: str = ""
    logged: tuple[str, ...] = field(default=())  # matches in log mode


def normalize(value: str) -> str:
    for _ in range(3):
        decoded = unquote_plus(value)
        if decoded == value:
            break
        value = decoded
    return value.lower()


def inspect(
    settings: WafSettings, target: bytes, headers: Iterable[tuple[bytes, bytes]]
) -> WafVerdict:
    if len(target) > settings.max_uri_length:
        return WafVerdict(414, "uri-length", f"URI of {len(target)} bytes")
    raw = target.decode("latin-1")
    path, _, query = raw.partition("?")
    values: dict[str, str] = {"path": normalize(path), "query": normalize(query)}
    headers = list(headers)
    logged: list[str] = []
    for rule in settings.active_rules:
        if rule.target.startswith("header:"):
            name = rule.target[7:].encode()
            subject = " ".join(normalize(v.decode("latin-1")) for n, v in headers if n == name)
        else:
            subject = values[rule.target]
        if subject and rule.pattern.search(subject):
            if settings.mode == "log":
                log.warning("WAF rule %s matched (log mode, allowed): %.200r", rule.id, raw)
                logged.append(rule.id)
                continue
            return WafVerdict(403, rule.id, f"WAF rule {rule.id}")
    return WafVerdict(0, logged=tuple(logged))
