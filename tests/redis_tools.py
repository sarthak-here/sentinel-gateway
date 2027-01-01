"""Access to a real Redis for tests.

Set SENTINEL_TEST_REDIS (default redis://127.0.0.1:6379/15). Without a reachable
Redis the tests are skipped, unless SENTINEL_REQUIRE_REDIS=1 (as in CI), where a
missing Redis is a failure rather than a silent skip.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import AsyncIterator

import pytest
import redis.asyncio as aioredis
from redis.exceptions import RedisError

from sentinel.ratelimit import RedisSettings

REDIS_URL = os.environ.get("SENTINEL_TEST_REDIS", "redis://127.0.0.1:6379/15")


@pytest.fixture
async def redis_settings() -> AsyncIterator[RedisSettings]:
    client = aioredis.Redis.from_url(REDIS_URL, socket_connect_timeout=0.5)
    try:
        await client.ping()
    except (RedisError, OSError) as exc:
        await client.aclose()
        if os.environ.get("SENTINEL_REQUIRE_REDIS") == "1":
            pytest.fail(f"Redis required but unreachable at {REDIS_URL}: {exc}")
        pytest.skip(f"no Redis at {REDIS_URL}")
    prefix = f"sentinel-test:{uuid.uuid4().hex}"  # never touch anything else in the DB
    yield RedisSettings(url=REDIS_URL, timeout=0.5, prefix=prefix)
    keys = [key async for key in client.scan_iter(f"{prefix}:*")]
    if keys:
        await client.delete(*keys)
    await client.aclose()
