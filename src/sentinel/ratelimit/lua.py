"""Rate-limit algorithms as Redis Lua scripts.

A script runs atomically inside Redis: no other command interleaves between
reading the state and writing it back, so two gateway nodes can never both
spend the last token (the read-modify-write race a GET + SET pair would have).
Time comes from Redis (``TIME``), not from the gateway nodes, so clock skew
between nodes cannot inflate anyone's limit.

Each limiter state lives in one hash key: single-key scripts work unchanged on
Redis Cluster, and the key expires once the state no longer matters.
"""

# KEYS[1] bucket; ARGV: rate (tokens per ms), capacity, cost.
# Returns {allowed (0/1), tokens left (floored), retry after ms}.
TOKEN_BUCKET = """
local rate = tonumber(ARGV[1])
local capacity = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local state = redis.call('HMGET', KEYS[1], 'tokens', 'ts')
local tokens = tonumber(state[1])
local ts = tonumber(state[2])
if tokens == nil or ts == nil then
  tokens = capacity
  ts = now
end
tokens = math.min(capacity, tokens + math.max(0, now - ts) * rate)
local allowed = 0
local retry = 0
if tokens >= cost then
  tokens = tokens - cost
  allowed = 1
else
  retry = math.ceil((cost - tokens) / rate)
end
redis.call('HSET', KEYS[1], 'tokens', tostring(tokens), 'ts', now)
-- Forget the bucket once it would be full again: a missing bucket means full.
redis.call('PEXPIRE', KEYS[1], math.ceil((capacity - tokens) / rate) + 1000)
return {allowed, math.floor(tokens), retry}
"""

# Sliding window counter. KEYS[1] state; ARGV: window (ms), limit.
# Keeps counts for the current and previous fixed windows and estimates the
# last `window` ms as prev * (unexpired share of the previous window) + cur.
# O(1) memory per key, unlike a log of timestamps, and no edge burst: a fixed
# window lets 2x the limit through around a window boundary.
# Returns {allowed (0/1), remaining (floored), retry after ms}.
SLIDING_WINDOW = """
local window = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local id = math.floor(now / window)
local state = redis.call('HMGET', KEYS[1], 'id', 'cur', 'prev')
local sid = tonumber(state[1])
local cur = tonumber(state[2]) or 0
local prev = tonumber(state[3]) or 0
if sid == nil then
  cur = 0
  prev = 0
elseif sid == id - 1 then
  prev = cur
  cur = 0
elseif sid ~= id then
  cur = 0
  prev = 0
end
local elapsed = now - id * window
local used = prev * (window - elapsed) / window + cur
local allowed = 0
local retry = 0
if used + 1 <= limit then
  cur = cur + 1
  used = used + 1
  allowed = 1
elseif cur + 1 <= limit then
  -- the previous window's share decays by prev/window per ms
  retry = math.min(math.ceil((used + 1 - limit) * window / prev), window - elapsed)
else
  -- this window alone is full: wait for it to end and then decay enough
  retry = (window - elapsed) + math.ceil(window * (1 - (limit - 1) / cur))
end
redis.call('HSET', KEYS[1], 'id', id, 'cur', cur, 'prev', prev)
redis.call('PEXPIRE', KEYS[1], window * 2)
return {allowed, math.floor(limit - used), retry}
"""
