import { sha256Hex } from '../crypto/secrets.ts'

export interface RateLimiterOptions {
  windowMs: number
  maxRequests: number
  maxKeys?: number
  nowMs?: () => number
}

interface Bucket {
  count: number
  resetAtMs: number
}

export interface RateLimitResult {
  allowed: boolean
  retryAfterSec: number
}

export function createRateLimiter(options: RateLimiterOptions) {
  const { windowMs, maxRequests } = options
  const maxKeys = Math.max(1, Math.floor(options.maxKeys ?? 5000))
  const nowMs = options.nowMs ?? Date.now
  const buckets = new Map<string, Bucket>()

  const prune = (now: number) => {
    for (const [key, bucket] of buckets.entries()) {
      if (bucket.resetAtMs <= now) {
        buckets.delete(key)
      }
    }
    while (buckets.size >= maxKeys) {
      const oldestKey = buckets.keys().next().value
      if (oldestKey === undefined) break
      buckets.delete(oldestKey)
    }
  }

  return function check(scope: string, rawClientKey: string, cost = 1): RateLimitResult {
    const now = nowMs()
    const safeCost = Number.isSafeInteger(cost) && cost > 0 ? cost : 1
    // Hash client identifiers so raw IP addresses are never retained in memory.
    const key = sha256Hex(`${scope}:${rawClientKey}`)
    const existing = buckets.get(key)

    if (!existing || existing.resetAtMs <= now) {
      if (existing) buckets.delete(key)
      if (buckets.size >= maxKeys) {
        prune(now)
      }
      buckets.set(key, { count: Math.min(safeCost, maxRequests), resetAtMs: now + windowMs })
      return {
        allowed: safeCost <= maxRequests,
        retryAfterSec: safeCost <= maxRequests ? 0 : Math.max(1, Math.ceil(windowMs / 1000)),
      }
    }

    // Refresh insertion order for LRU eviction.
    buckets.delete(key)
    buckets.set(key, existing)

    if (existing.count + safeCost > maxRequests) {
      return {
        allowed: false,
        retryAfterSec: Math.max(1, Math.ceil((existing.resetAtMs - now) / 1000)),
      }
    }

    existing.count += safeCost
    return { allowed: true, retryAfterSec: 0 }
  }
}
