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
