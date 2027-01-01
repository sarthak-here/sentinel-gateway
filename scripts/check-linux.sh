#!/usr/bin/env sh
# Run the same checks as CI inside a Linux container (catches OS-specific
# networking behaviour before pushing). Usage: sh scripts/check-linux.sh [3.13|3.14]
# Starts a throwaway Redis on a private Docker network for the rate-limit tests.
set -eu
PY="${1:-3.13}"
ROOT="$(cd "$(dirname "$0")/.." && pwd -W 2>/dev/null || pwd)"
NET="sentinel-check-$$"
docker network create "$NET" >/dev/null
trap 'docker rm -f "$NET-redis" >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1' EXIT
docker run -d --rm --name "$NET-redis" --network "$NET" redis:7-alpine >/dev/null
MSYS_NO_PATHCONV=1 docker run --rm -v "$ROOT:/src" -w /src --network "$NET" \
  -e UV_PROJECT_ENVIRONMENT=/tmp/venv -e UV_LINK_MODE=copy \
  -e SENTINEL_TEST_REDIS="redis://$NET-redis:6379/15" -e SENTINEL_REQUIRE_REDIS=1 \
  "ghcr.io/astral-sh/uv:python${PY}-bookworm-slim" \
  sh -c "uv sync --locked -q && uv run ruff check && uv run ruff format --check && uv run mypy && uv run pytest -q"
