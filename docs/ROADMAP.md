# Sentinel roadmap

Built during days 1-10 of a 30-day build. Every day ends with a push.

## Day 1: Scaffold + raw asyncio TCP proxy

_Learn: Event loop, StreamReader/StreamWriter, drain() backpressure, graceful shutdown_

- [x] `chore: scaffold project with uv, ruff, mypy and pytest`
- [x] `feat(core): asyncio TCP server with uvloop and graceful shutdown`
- [x] `feat(proxy): bidirectional byte piping to a single upstream`
- [x] `ci: add GitHub Actions lint and test workflow`

## Day 2: HTTP/1.1 reverse proxy

_Learn: HTTP message framing, keep-alive, chunked encoding, streaming bodies_

- [x] `feat(http): parse requests with h11 and enforce header/body size limits`
- [x] `feat(proxy): forward requests and stream responses without buffering`
- [x] `feat(http): keep-alive and chunked transfer handling`
- [x] `test: integration tests against a fake upstream`

## Day 3: Routing + header hygiene + hot reload

_Learn: Hop-by-hop headers, X-Forwarded-For/Proto, atomic config swap_

- [ ] `feat(router): host and path-prefix routing from YAML config`
- [ ] `feat(proxy): strip hop-by-hop headers and add X-Forwarded-* headers`
- [ ] `feat(config): hot-reload config by atomic reference swap`
- [ ] `test: routing table unit tests`

## Day 4: Connection pool + load balancing + health checks

_Learn: Why pooling matters (TCP/TLS handshakes), LB algorithms, consistent hashing_

- [ ] `feat(pool): per-upstream keep-alive connection pool with limits`
- [ ] `feat(lb): round-robin and least-connections balancers`
- [ ] `feat(lb): consistent-hash balancer for sticky routing`
- [ ] `feat(health): active health checks with eject and re-admit`
- [ ] `test: balancer distribution tests`

## Day 5: Resilience patterns

_Learn: Timeouts/deadlines, idempotency and retries, retry storms, circuit breaker states_

- [ ] `feat(resilience): per-route timeouts and deadline propagation`
- [ ] `feat(resilience): retries with exponential backoff and jitter for idempotent methods`
- [ ] `feat(resilience): circuit breaker with closed/open/half-open states`
- [ ] `feat(resilience): per-upstream bulkhead semaphores`
- [ ] `test: fault-injection tests with a flaky upstream`

## Day 6: Security I: authentication

_Learn: JWT pitfalls (alg=none, alg confusion), JWKS rotation, CORS_

- [ ] `feat(auth): API key auth with hashed keys`
- [ ] `feat(auth): JWT validation with cached JWKS and kid rotation`
- [ ] `feat(security): CORS policy and security response headers`
- [ ] `test: auth tests for expired, alg=none and wrong-audience tokens`

## Day 7: Security II: rate limiting + hardening

_Learn: Token bucket vs sliding window, Redis Lua atomicity, request smuggling, slowloris_

- [ ] `feat(ratelimit): distributed token bucket as an atomic Redis Lua script`
- [ ] `feat(ratelimit): sliding-window limiter keyed by tenant and route`
- [ ] `feat(security): slowloris guard with header read timeout and per-IP connection cap`
- [ ] `feat(security): reject ambiguous Content-Length/Transfer-Encoding requests`
- [ ] `feat(security): IP allow/deny lists and basic WAF rules`

## Day 8: TLS, mTLS, WebSocket and SSE pass-through

_Learn: TLS termination, mutual TLS, HTTP Upgrade, streaming flush and idle timeouts_

- [ ] `feat(tls): TLS termination with certificate hot-reload in a thread`
- [ ] `feat(tls): mTLS from gateway to upstreams`
- [ ] `feat(proxy): WebSocket upgrade tunnelling`
- [ ] `feat(proxy): SSE streaming with flush and idle timeouts`

## Day 9: Multi-process runtime, control plane, observability

_Learn: SO_REUSEPORT, data plane vs control plane, histograms and tracing_

- [ ] `feat(runtime): one event loop per core with SO_REUSEPORT workers`
- [ ] `feat(admin): gRPC/REST admin API to push route config`
- [ ] `feat(obs): Prometheus latency histograms per route`
- [ ] `feat(obs): OpenTelemetry tracing and structured access logs`

## Day 10: Benchmarks, ADRs, docs

_Learn: Load testing methodology, profiling with py-spy, writing ADRs_

- [ ] `perf: k6 load-test scripts and docker-compose bench environment`
- [ ] `perf: benchmark against Nginx and record p50/p99 overhead`
- [ ] `docs: architecture decision records`
- [ ] `docs: README architecture diagram and benchmark results`

## Stretch goals

- [ ] REST -> gRPC transcoding route
- [ ] HTTP/2 upstreams
- [ ] Plugin system for custom filters
