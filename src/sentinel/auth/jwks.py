"""JWKS (JSON Web Key Set) cache with key rotation.

Identity providers rotate signing keys by publishing the new key in the JWKS
before they start signing with it, and keep the old key there until tokens
signed with it have expired. The cache therefore:

* serves keys from memory (no network I/O on the request path when warm),
* refetches after ``cache_ttl``, or early when a token names an unknown ``kid``
  (a rotation happened), but at most once per ``refresh_min_interval``, so a
  flood of tokens with random kids cannot turn the gateway into a DoS tool
  against the identity provider,
* single-flights refreshes: 1,000 concurrent requests trigger one fetch,
* keeps the last good key set when a fetch fails (the IdP being down must not
  log everybody out).
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import jwt

log = logging.getLogger(__name__)

MAX_JWKS_BYTES = 1 << 20

Fetcher = Callable[[], Awaitable[bytes]]


@dataclass(frozen=True, slots=True)
class SigningKey:
    jwk: jwt.PyJWK
    alg: str | None  # the JWK's own "alg", if it declares one


class JwksError(Exception):
    pass


def url_fetcher(url: str, timeout: float = 5.0) -> Fetcher:
    async def fetch() -> bytes:
        async with (
            httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client,
            client.stream("GET", url, headers={"Accept": "application/json"}) as resp,
        ):
            resp.raise_for_status()
            body = bytearray()
            async for chunk in resp.aiter_bytes():
                body += chunk
                if len(body) > MAX_JWKS_BYTES:
                    raise JwksError(f"JWKS larger than {MAX_JWKS_BYTES} bytes")
            return bytes(body)

    return fetch


def file_fetcher(path: str) -> Fetcher:
    async def fetch() -> bytes:
        return await asyncio.to_thread(Path(path).read_bytes)

    return fetch


def parse_jwks(raw: bytes) -> dict[str, SigningKey]:
    try:
        doc: Any = json.loads(raw)
    except ValueError as exc:
        raise JwksError(f"JWKS is not JSON: {exc}") from None
    entries = doc.get("keys") if isinstance(doc, dict) else None
    if not isinstance(entries, list):
        raise JwksError('JWKS must be an object with a "keys" list')
    keys: dict[str, SigningKey] = {}
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("use", "sig") != "sig":
            continue
        kid = entry.get("kid")
        if not isinstance(kid, str) or not kid:
            continue  # we require kid on tokens, so a key without one is unusable
        try:
            jwk = jwt.PyJWK(entry)
        except jwt.PyJWTError as exc:
            log.warning("skipping unusable JWK %r: %s", kid, exc)
            continue
        keys[kid] = SigningKey(jwk, entry.get("alg"))
    if not keys:
        raise JwksError("JWKS contains no usable signing keys")
    return keys


class JwksCache:
    def __init__(
        self,
        fetch: Fetcher,
        *,
        ttl: float,
        refresh_min_interval: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._fetch = fetch
        self._ttl = ttl
        self._min_interval = refresh_min_interval
        self._clock = clock
        self._keys: dict[str, SigningKey] = {}
        self._fetched_at: float | None = None  # last successful fetch
        self._attempted_at: float | None = None  # last fetch attempt
        self._lock = asyncio.Lock()
        self._generation = 0  # bumped when a fetch *finishes* (success or failure)
        self.fetches = 0  # attempts, for tests and metrics

    async def get(self, kid: str) -> SigningKey | None:
        now = self._clock()
        stale = self._fetched_at is None or now - self._fetched_at >= self._ttl
        if stale or kid not in self._keys:
            await self._refresh()
        return self._keys.get(kid)

    async def _refresh(self) -> None:
        # Captured before waiting: if a fetch completes while we wait for the lock,
        # its result is at least as new as anything we would fetch. (Comparing the
        # attempt *start* time instead is a bug: requests arriving mid-fetch see the
        # new start time, and each fetches again after the lock is released.)
        generation = self._generation
        async with self._lock:
            if self._generation != generation:
                return  # single flight: someone fetched while we waited
            now = self._clock()
            if self._attempted_at is not None and now - self._attempted_at < self._min_interval:
                return  # rate limit: unknown kids must not hammer the IdP
            self._attempted_at = now
            self.fetches += 1
            try:
                self._keys = parse_jwks(await self._fetch())
            except (OSError, httpx.HTTPError, JwksError) as exc:
                # Keep the last good keys: an IdP outage must not reject valid tokens.
                log.error("JWKS refresh failed, keeping %d cached key(s): %s", len(self._keys), exc)
                return
            finally:
                self._generation += 1
            self._fetched_at = now
            log.info("JWKS refreshed: %d key(s) %s", len(self._keys), sorted(self._keys))
