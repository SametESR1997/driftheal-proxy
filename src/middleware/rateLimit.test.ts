import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createRateLimiter } from './rateLimit.ts'

describe('createRateLimiter', () => {
  it('enforces maxRequests and resets after windowMs elapses', () => {
    let now = 1_000
    const check = createRateLimiter({ windowMs: 10_000, maxRequests: 2, nowMs: () => now })

    assert.deepEqual(check('auth', '192.0.2.1'), { allowed: true, retryAfterSec: 0 })
    assert.deepEqual(check('auth', '192.0.2.1'), { allowed: true, retryAfterSec: 0 })
    const blocked = check('auth', '192.0.2.1')
    assert.equal(blocked.allowed, false)
    assert.equal(blocked.retryAfterSec, 10)

    now += 5_000
    const midWindow = check('auth', '192.0.2.1')
    assert.equal(midWindow.allowed, false)
    assert.equal(midWindow.retryAfterSec, 5)

    now += 5_000
    assert.deepEqual(check('auth', '192.0.2.1'), { allowed: true, retryAfterSec: 0 })
  })

  it('accounts for request cost and sanitizes invalid cost values', () => {
    const check = createRateLimiter({ windowMs: 60_000, maxRequests: 5, nowMs: () => 0 })

    assert.equal(check('replay', 'u1', 3).allowed, true)
    assert.equal(check('replay', 'u1', 3).allowed, false)
    // Invalid cost falls back to 1.
    assert.equal(check('replay', 'u1', 0).allowed, true)
    assert.equal(check('replay', 'u1', -5).allowed, true)
    assert.equal(check('replay', 'u1', 1.5).allowed, false)

    // Cost larger than maxRequests is rejected immediately without overflowing the bucket.
    const huge = check('replay', 'u2', 10)
    assert.equal(huge.allowed, false)
    assert.equal(huge.retryAfterSec, 60)
    assert.equal(check('replay', 'u2', 1).allowed, false)
  })

  it('prunes expired keys and evicts least-recently-used keys when at maxKeys capacity', () => {
    let now = 0
    const check = createRateLimiter({ windowMs: 10_000, maxRequests: 1, maxKeys: 2, nowMs: () => now })

    assert.equal(check('s', 'k1').allowed, true)
    assert.equal(check('s', 'k2').allowed, true)
    // Touch k1 so k2 becomes the least-recently-used entry.
    assert.equal(check('s', 'k1').allowed, false)
    // Adding k3 must evict k2 (not k1).
    assert.equal(check('s', 'k3').allowed, true)
    assert.equal(check('s', 'k1').allowed, false)
    assert.equal(check('s', 'k2').allowed, true)

    // Expired entries are purged before evicting live entries.
    now = 11_000
    assert.equal(check('s', 'k4').allowed, true)
    assert.equal(check('s', 'k1').allowed, true)
  })
})
