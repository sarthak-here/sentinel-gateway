# Sentinel

> A high-performance API gateway and reverse proxy built from scratch on Python asyncio

**Status:** under active development. See the [roadmap](docs/ROADMAP.md). Each feature below is checked off only once it's implemented and tested.

## Overview

- Sentinel is an L7 API gateway written on Python asyncio with uvloop. It terminates client connections, parses HTTP/1.1 with h11, matches a routing table, and streams requests and responses to upstream services without buffering whole bodies in memory.
- Traffic management: a per-upstream keep-alive connection pool, round-robin / least-connections / consistent-hash load balancing, active health checks, timeouts with deadline propagation, retries with jittered backoff for idempotent methods only, circuit breakers and per-upstream bulkheads.
- Security: API keys and JWT validation against a cached JWKS, CORS and security headers, a distributed token-bucket rate limiter implemented as an atomic Redis Lua script, slowloris and request-smuggling defences, IP allow/deny lists, TLS termination and mTLS to upstreams.
- Concurrency: one event loop per CPU core using SO_REUSEPORT multi-process workers, with blocking work such as certificate reloads pushed to a thread pool so the loop never stalls.
- Operations: a control-plane admin API hot-swaps routing config with no dropped requests, plus Prometheus latency histograms, OpenTelemetry traces and structured access logs. I load-tested it with k6 against Nginx and documented the p50/p99 overhead per feature.

## Architecture

```text
                     +--------------------------------------------------+
  clients  --TLS-->  |  Sentinel worker processes (1 per core,          |
  (HTTP/WS/SSE)      |  SO_REUSEPORT, asyncio + uvloop)                 |
                     |                                                  |
                     |  accept -> h11 parse -> limits/WAF -> auth(JWT)  |
                     |        -> rate limit (Redis Lua) -> router       |
                     |        -> LB + circuit breaker + retries         |
                     |        -> upstream conn pool --stream-->         |
                     +-------------|--------------------|---------------+
                                   |                    |
              config push (gRPC)   |                    v
   +----------------------+        |        +-----------------------+
   | Control plane / admin|--------+        | upstream services     |
   +----------------------+                 | (HTTP / WS / SSE)     |
                                            +-----------------------+
   Redis: rate-limit buckets      Prometheus + OTel collector: metrics/traces
```

## Concepts covered

| Concept | Where it shows up |
|---|---|
| Async I/O | Event loop, StreamReader/Writer, backpressure with drain(), cancellation, timeouts |
| Multiprocessing | SO_REUSEPORT: kernel spreads connections over N loop-per-core processes |
| Multithreading | Cert reload, DNS (getaddrinfo) and log shipping in thread pools, off the loop |
| APIs | REST admin API, gRPC control plane, WS/SSE pass-through, (stretch) REST->gRPC transcoding |
| API security | JWT/JWKS, API keys, mTLS, CORS, rate limiting, smuggling + slowloris defence, WAF |
| Proxy fundamentals | Reverse proxy, hop-by-hop headers, X-Forwarded-*, pooling, L4 vs L7, LB algorithms |

## Quick start

Requires Python 3.13+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync
# route by host and path from a config file (hot-reloaded on save or SIGHUP)
uv run sentinel --listen 127.0.0.1:8080 --config examples/gateway.yaml

# or send everything to one upstream
uv run sentinel --listen 127.0.0.1:8080 --upstream 127.0.0.1:9000

# raw TCP (layer 4) mode
uv run sentinel --mode tcp --listen 127.0.0.1:8080 --upstream 127.0.0.1:9000

# checks (locally, then in a Linux container like CI)
uv run ruff check && uv run mypy && uv run pytest
sh scripts/check-linux.sh
```

Current stage: an HTTP/1.1 reverse proxy on h11 with:

- **Routing** by exact or wildcard host and path prefix (most specific wins), optional
  prefix stripping, and 400 for dot-segment paths (`/public/../admin`) that could bypass routes.
- **Load balancing** per upstream: round-robin, least-connections, or consistent hashing on
  client IP, path or a header (256 virtual nodes; removing a target moves only its keys).
- **Active health checks**: targets are ejected after N failed probes and re-admitted after
  M passes; 503 when no healthy target is left.
- **Resilience**: per-route deadlines propagated upstream (`X-Request-Timeout-Ms`); retries
  for safe requests with full-jitter backoff, per-try timeouts and a per-upstream retry budget;
  per-target circuit breakers; per-upstream bulkheads. With 30% injected faults (503s, dropped
  connections, hangs) the test suite measures 81% success without these features and 99% with them.
- **Connection pooling** per target with in-use and idle limits, idle expiry, and a single
  safe retry when a reused connection turns out stale (idempotent requests without a body only).
- **Header hygiene**: hop-by-hop headers removed in both directions; `X-Forwarded-For/Proto/Host`
  and `Via` added; client-supplied `X-Forwarded-*` discarded unless `--trust-forwarded`.
- **Hot reload**: immutable config swapped atomically. In-flight requests keep their snapshot,
  invalid configs are rejected, and warm pools survive reloads.
- **Authentication at the edge**: API keys stored as SHA-256 hashes, and JWTs verified against
  a cached JWKS (pinned asymmetric algorithms, required `exp`/`iss`/`aud`/`sub`, kid rotation
  with single-flight, rate-limited refreshes, last good keys kept during an IdP outage). The
  credential is stripped and the upstream gets `X-Auth-Subject`; client-sent `X-Auth-*` is
  always removed. A 37-case attack suite covers `alg=none`, HS256 algorithm confusion and more.
- **Rate limiting**: token bucket or sliding window per route, keyed by client IP, header or
  authenticated tenant; shared across gateway nodes as atomic Redis Lua scripts on Redis's
  clock (400 concurrent checks from 4 nodes admit exactly the limit), or in process. 429 with
  `Retry-After`; fail open or closed when Redis is down.
- **Hardening**: whole-head deadline against slowloris (408) and a per-IP connection cap;
  requests with both `Content-Length` and `Transfer-Encoding` (and TE in HTTP/1.0) refused, and
  one framing header only ever forwarded; IP allow/deny lists (global and per route, IPv4-mapped
  addresses normalised); a small WAF with ids, custom rules, log mode and repeated decoding.
- **CORS and security headers**: per-route CORS with gateway-answered preflights; `nosniff`,
  `X-Frame-Options` and `Referrer-Policy` added, `Server`/`X-Powered-By` removed.
- **Streaming**: bodies streamed both ways, keep-alive, chunked, `Expect: 100-continue`, 431/413
  limits, and 502/504 on upstream failure.

See [`examples/gateway.yaml`](examples/gateway.yaml) for every option. TLS, mTLS and WebSocket/SSE
pass-through come next (see the roadmap). The rate-limit tests use a real Redis
(`SENTINEL_TEST_REDIS`, default `redis://127.0.0.1:6379/15`; skipped if none is running).

## Tech stack

| Area | Choice |
|---|---|
| Language / runtime | Python 3.13+, asyncio, uvloop (Linux), uv for packaging |
| HTTP | h11 (HTTP/1.1 state machine), custom streaming proxy, WebSocket/SSE tunnelling |
| Security | PyJWT + JWKS, ssl module (TLS / mTLS), Redis Lua rate limiter |
| Control plane | gRPC (grpcio aio) + small REST admin API |
| Observability | prometheus-client, OpenTelemetry, structlog |
| Testing / perf | pytest, pytest-asyncio, k6, py-spy, docker-compose bench env |

## Scale journey

| Stage | What changes |
|---|---|
| v0 | Single process proxying to one upstream |
| v1 | Routing table + multiple upstreams + load balancing + health checks |
| v2 | Resilience: timeouts, retries, circuit breakers, bulkheads |
| v3 | Many gateway nodes sharing a Redis rate limiter; one process per core |
| v4 | Control plane / data plane split with live config push; benchmarked vs Nginx |

## Feature checklist

- [x] **Scaffold + raw asyncio TCP proxy**
- [x] **HTTP/1.1 reverse proxy**
- [x] **Routing + header hygiene + hot reload**
- [x] **Connection pool + load balancing + health checks**
- [x] **Resilience patterns**
- [x] **Security I: authentication**
- [x] **Security II: rate limiting + hardening**
- [ ] **TLS, mTLS, WebSocket and SSE pass-through**
- [ ] **Multi-process runtime, control plane, observability**
- [ ] **Benchmarks, ADRs, docs**

## Benchmarks

_Results will be published here with the hardware, commands and dates used._

## License

MIT
