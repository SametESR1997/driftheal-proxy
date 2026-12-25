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
  const maxKeys = options.maxKeys ?? 5000
  const nowMs = options.nowMs ?? Date.now
  const buckets = new Map<string, Bucket>()

  const prune = (now: number) => {
    for (const [key, bucket] of buckets.entries()) {
      if (bucket.resetAtMs <= now) {
        buckets.delete(key)
      }
    }
    if (buckets.size >= maxKeys) {
      const oldestKey = buckets.keys().next().value
      if (oldestKey !== undefined) {
        buckets.delete(oldestKey)
      }
    }
  }

  return function check(scope: string, rawClientKey: string): RateLimitResult {
    const now = nowMs()
    // Hash client identifiers so raw IP addresses are never retained in memory.
    const key = sha256Hex(`${scope}:${rawClientKey}`)
    const existing = buckets.get(key)

    if (!existing || existing.resetAtMs <= now) {
      if (buckets.size >= maxKeys) {
        prune(now)
      }
      buckets.set(key, { count: 1, resetAtMs: now + windowMs })
      return { allowed: true, retryAfterSec: 0 }
    }

    if (existing.count >= maxRequests) {
      return {
        allowed: false,
        retryAfterSec: Math.max(1, Math.ceil((existing.resetAtMs - now) / 1000)),
      }
    }

    existing.count += 1
    return { allowed: true, retryAfterSec: 0 }
  }
}
