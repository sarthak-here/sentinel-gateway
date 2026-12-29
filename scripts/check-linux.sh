#!/usr/bin/env sh
# Run the same checks as CI inside a Linux container (catches OS-specific
# networking behaviour before pushing). Usage: sh scripts/check-linux.sh [3.13|3.14]
set -eu
PY="${1:-3.13}"
ROOT="$(cd "$(dirname "$0")/.." && pwd -W 2>/dev/null || pwd)"
MSYS_NO_PATHCONV=1 docker run --rm -v "$ROOT:/src" -w /src \
  -e UV_PROJECT_ENVIRONMENT=/tmp/venv -e UV_LINK_MODE=copy \
  "ghcr.io/astral-sh/uv:python${PY}-bookworm-slim" \
  sh -c "uv sync --locked -q && uv run ruff check && uv run ruff format --check && uv run mypy && uv run pytest -q"
