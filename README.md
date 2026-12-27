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
# HTTP reverse proxy (default): forward :8080 to a service on :9000
uv run sentinel --listen 127.0.0.1:8080 --upstream 127.0.0.1:9000

# raw TCP (layer 4) mode
uv run sentinel --mode tcp --listen 127.0.0.1:8080 --upstream 127.0.0.1:9000

# checks
uv run ruff check && uv run mypy && uv run pytest
```

Current stage: an HTTP/1.1 reverse proxy on h11. It streams bodies both ways
without buffering, keeps client connections alive, handles chunked encoding and
`Expect: 100-continue`, enforces header (431) and body (413) limits, and maps
upstream failures to 502/504. Routing, pooling and load balancing come next
(see the roadmap).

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
- [ ] **Routing + header hygiene + hot reload**
- [ ] **Connection pool + load balancing + health checks**
- [ ] **Resilience patterns**
- [ ] **Security I: authentication**
- [ ] **Security II: rate limiting + hardening**
- [ ] **TLS, mTLS, WebSocket and SSE pass-through**
- [ ] **Multi-process runtime, control plane, observability**
- [ ] **Benchmarks, ADRs, docs**

## Benchmarks

_Results will be published here with the hardware, commands and dates used._

## License

MIT
