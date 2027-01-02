import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { encryptSecret, generateMasterKey, sha256Hex } from '../crypto/secrets.ts'
import { MetricsRegistry } from '../observability/metrics.ts'
import { MemoryStore } from '../store/memory.ts'
import {
  computeJitteredBackoffMs,
  parseRetryAfterMs,
  processDueEvents,
  processSingleEvent,
  replayEvent,
} from './worker.ts'

async function setupFixture(opts?: { goldenSchema?: Record<string, unknown> | null }) {
  const store = new MemoryStore()
  const masterKey = generateMasterKey()
  const userA = await store.createUser({ email: 'a@example.com', name: 'A', passwordHash: 'x:y' })
  const userB = await store.createUser({ email: 'b@example.com', name: 'B', passwordHash: 'x:y' })
  const endpointId = 'ep-worker-1'
  const endpoint = await store.createEndpoint({
    id: endpointId,
    ownerId: userA.id,
    name: 'EP',
    provider: 'custom',
    targetUrl: 'https://hooks.example.com/receive',
    authType: 'shared_secret',
    authConfigEncrypted: encryptSecret(
      JSON.stringify({ type: 'shared_secret', headerName: 'x-webhook-secret', secret: 's' }),
      masterKey,
      { scope: 'endpoint', id: endpointId, ownerId: userA.id, purpose: 'auth_config' },
    ),
    targetSecretEncrypted: null,
    mode: 'safe',
    goldenSchema: opts?.goldenSchema ?? null,
    retentionDays: 30,
    maxBodyBytes: 1024 * 1024,
  })
  const raw = new TextEncoder().encode('{"id":"evt_1","totalAmount":42}')
  const saved = await store.saveEvent({
    endpointId: endpoint.id,
    ownerId: userA.id,
    provider: 'custom',
    idempotencyKey: 'k1',
    contentType: 'application/json',
    safeHeaders: {},
    rawBody: raw,
    rawBodySha256: sha256Hex(raw),
    authMethod: 'shared_secret',
    receivedAtIso: '2026-12-26T10:00:00.000Z',
  })
  return { store, masterKey, userA, userB, endpoint, eventId: saved.eventId }
}

describe('replay atomicity and race conditions', () => {
  it('allows only one of two concurrent replay requests to claim an event', async () => {
    const { store, masterKey, userA, eventId } = await setupFixture()
    await store.updateEvent(eventId, { status: 'dlq', nextAttemptAtIso: null, leaseExpiresAtIso: null, leaseOwner: null })

    let release!: () => void
    const gate = new Promise<void>((resolve) => { release = resolve })
    const deliverIds: string[] = []
    const deliveredIdempotencyKeys: Array<string | null | undefined> = []
    const deliver = async (input: { eventId: string; idempotencyKey?: string | null }) => {
      deliverIds.push(input.eventId)
      deliveredIdempotencyKeys.push(input.idempotencyKey)
      await gate
      return { ok: true, statusCode: 200, errorCode: null, durationMs: 5 }
    }

    const r1 = replayEvent(eventId, userA.id, { store, masterKey, deliver, nowMs: () => Date.parse('2026-12-26T10:01:00.000Z') })
    const r2 = replayEvent(eventId, userA.id, { store, masterKey, deliver, nowMs: () => Date.parse('2026-12-26T10:01:00.000Z') })
    // Let both reach claim/deliver before releasing.
    await new Promise((resolve) => setTimeout(resolve, 20))
    release()
    const [res1, res2] = await Promise.all([r1, r2])

    const successes = [res1, res2].filter((r) => r.ok)
    const busy = [res1, res2].filter((r) => !r.ok && r.reason === 'busy')
    assert.equal(successes.length, 1)
    assert.equal(busy.length, 1)
    assert.deepEqual(deliverIds, [eventId])
    assert.deepEqual(deliveredIdempotencyKeys, ['k1'])
  })

  it('rejects replay on worker-leased event and allows reclaim after lease expires', async () => {
    const { store, masterKey, userA, eventId } = await setupFixture()
    const t0 = '2026-12-26T10:00:00.000Z'
    const claimed = await store.listDueEvents(t0, 10, 30_000, 'worker-1')
    assert.equal(claimed.length, 1)
    assert.equal(claimed[0].leaseOwner, 'worker-1')
    assert.equal(claimed[0].nextAttemptAtIso, t0)

    const busyRes = await replayEvent(eventId, userA.id, {
      store,
      masterKey,
      deliver: async () => ({ ok: true, statusCode: 200, errorCode: null, durationMs: 1 }),
      nowMs: () => Date.parse('2026-12-26T10:00:10.000Z'),
    })
    assert.deepEqual(busyRes, { ok: false, reason: 'busy' })

    // After lease expires, explicit allowedStatuses permits reclaiming the event using the same event ID.
    let seenEventId = ''
    const reclaimed = await replayEvent(eventId, userA.id, {
      store,
      masterKey,
      allowedStatuses: ['accepted', 'dlq', 'drift_detected'],
      deliver: async (input) => {
        seenEventId = input.eventId
        return { ok: true, statusCode: 200, errorCode: null, durationMs: 1 }
      },
      nowMs: () => Date.parse('2026-12-26T10:00:31.000Z'),
    })
    assert.deepEqual(reclaimed, { ok: true, outcome: 'delivered' })
    assert.equal(seenEventId, eventId)
  })

  it('releases the replay lease and schedules a retry after an unexpected processing error', async () => {
    const { store, masterKey, userA, eventId } = await setupFixture()
    await store.updateEvent(eventId, {
      status: 'dlq', nextAttemptAtIso: null, leaseExpiresAtIso: null, leaseOwner: null,
    })
    const originalFindEndpoint = store.findEndpointById.bind(store)
    let failOnce = true
    store.findEndpointById = async (endpointId) => {
      if (failOnce) {
        failOnce = false
        throw new Error('temporary_store_error')
      }
      return originalFindEndpoint(endpointId)
    }

    const replay = await replayEvent(eventId, userA.id, {
      store, masterKey, nowMs: () => Date.parse('2026-12-26T10:01:00.000Z'),
    })
    assert.deepEqual(replay, { ok: true, outcome: 'retrying' })
    const stored = await store.findEventById(eventId)
    assert.equal(stored?.status, 'retrying')
    assert.equal(stored?.attemptCount, 1)
    assert.equal(stored?.leaseOwner, null)
    assert.ok(stored?.nextAttemptAtIso)
  })

  it('supports replay of DLQ, drift_detected, failed-then-success, and blocks cross-tenant replay', async () => {
    const { store, masterKey, userA, userB, eventId } = await setupFixture({
      goldenSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['id', 'totalAmount'],
        properties: { id: { type: 'string' }, totalAmount: { type: 'number' } },
      },
    })

    // Cross-tenant replay returns not_found.
    assert.deepEqual(
      await replayEvent(eventId, userB.id, { store, masterKey }),
      { ok: false, reason: 'not_found' },
    )

    // Drift-detected replay succeeds once status is drift_detected (re-checks schema).
    await store.updateEvent(eventId, { status: 'drift_detected', leaseExpiresAtIso: null, leaseOwner: null })
    const driftReplay = await replayEvent(eventId, userA.id, {
      store,
      masterKey,
      deliver: async () => ({ ok: false, statusCode: 502, errorCode: 'http_502', durationMs: 5 }),
      nowMs: () => Date.parse('2026-12-26T10:05:00.000Z'),
    })
    assert.deepEqual(driftReplay, { ok: true, outcome: 'retrying' })

    // Failed delivery moves to DLQ on max attempts, then successful replay delivers with same event ID.
    const ev = (await store.findEventById(eventId))!
    assert.equal(
      await processSingleEvent(ev, {
        store,
        masterKey,
        maxAttempts: 2,
        deliver: async () => ({ ok: false, statusCode: 500, errorCode: 'http_500', durationMs: 5 }),
        nowMs: () => Date.parse('2026-12-26T10:06:00.000Z'),
      }),
      'dlq',
    )

    const seenIds: string[] = []
    const dlqReplay = await replayEvent(eventId, userA.id, {
      store,
      masterKey,
      deliver: async (input) => {
        seenIds.push(input.eventId)
        return { ok: true, statusCode: 200, errorCode: null, durationMs: 3 }
      },
      nowMs: () => Date.parse('2026-12-26T10:07:00.000Z'),
    })
    assert.deepEqual(dlqReplay, { ok: true, outcome: 'delivered' })
    assert.deepEqual(seenIds, [eventId])
    const finalEv = await store.findEventById(eventId)
    assert.equal(finalEv?.leaseExpiresAtIso, null)
    assert.equal(finalEv?.leaseOwner, null)
  })

  it('resets the retry budget when replaying a DLQ event', async () => {
    const { store, masterKey, userA, eventId } = await setupFixture()
    await store.updateEvent(eventId, {
      status: 'dlq',
      attemptCount: 4,
      nextAttemptAtIso: null,
      leaseExpiresAtIso: null,
      leaseOwner: null,
    })

    const replay = await replayEvent(eventId, userA.id, {
      store,
      masterKey,
      maxAttempts: 5,
      deliver: async () => ({ ok: false, statusCode: 503, errorCode: 'http_503', durationMs: 1 }),
      nowMs: () => Date.parse('2026-12-26T10:08:00.000Z'),
    })
    assert.deepEqual(replay, { ok: true, outcome: 'retrying' })
    const after = await store.findEventById(eventId)
    assert.equal(after?.attemptCount, 1)
    assert.equal(after?.status, 'retrying')
  })
})

describe('bounded delivery concurrency', () => {
  it('runs different endpoints concurrently while preserving per-endpoint order', async () => {
    const { store, masterKey, userA, endpoint } = await setupFixture()
    const otherEndpointId = 'ep-worker-2'
    const otherEndpoint = await store.createEndpoint({
      id: otherEndpointId,
      ownerId: userA.id, name: 'EP 2', provider: 'custom', targetUrl: 'https://hooks.example.com/receive-2',
      authType: 'shared_secret',
      authConfigEncrypted: encryptSecret(
        JSON.stringify({ type: 'shared_secret', headerName: 'x-hook-secret', secret: 's' }),
        masterKey,
        { scope: 'endpoint', id: otherEndpointId, ownerId: userA.id, purpose: 'auth_config' },
      ),
      targetSecretEncrypted: null, mode: 'safe', goldenSchema: null, retentionDays: 30,
      maxBodyBytes: 1024 * 1024,
    })
    const secondForFirstEndpoint = new TextEncoder().encode('{"id":"evt_2"}')
    await store.saveEvent({
      endpointId: endpoint.id, ownerId: userA.id, provider: 'custom', idempotencyKey: 'k2',
      contentType: 'application/json', safeHeaders: {}, rawBody: secondForFirstEndpoint,
      rawBodySha256: sha256Hex(secondForFirstEndpoint), authMethod: 'shared_secret',
      receivedAtIso: '2026-12-26T10:00:01.000Z',
    })
    const eventForSecondEndpoint = new TextEncoder().encode('{"id":"evt_3"}')
    await store.saveEvent({
      endpointId: otherEndpoint.id, ownerId: userA.id, provider: 'custom', idempotencyKey: 'k3',
      contentType: 'application/json', safeHeaders: {}, rawBody: eventForSecondEndpoint,
      rawBodySha256: sha256Hex(eventForSecondEndpoint), authMethod: 'shared_secret',
      receivedAtIso: '2026-12-26T10:00:02.000Z',
    })

    let active = 0
    let maxActive = 0
    const activeByEndpoint = new Map<string, number>()
    const maxByEndpoint = new Map<string, number>()
    const result = await processDueEvents({
      store,
      masterKey,
      maxConcurrentEndpoints: 2,
      deliver: async ({ endpointId }) => {
        active += 1
        maxActive = Math.max(maxActive, active)
        const endpointActive = (activeByEndpoint.get(endpointId) ?? 0) + 1
        activeByEndpoint.set(endpointId, endpointActive)
        maxByEndpoint.set(endpointId, Math.max(maxByEndpoint.get(endpointId) ?? 0, endpointActive))
        await new Promise((resolve) => setTimeout(resolve, 25))
        active -= 1
        activeByEndpoint.set(endpointId, endpointActive - 1)
        return { ok: true, statusCode: 204, errorCode: null, durationMs: 25 }
      },
      nowMs: () => Date.parse('2026-12-26T10:00:10.000Z'),
    })

    assert.equal(result.processed, 3)
    assert.equal(maxActive, 2)
    assert.equal(maxByEndpoint.get(endpoint.id), 1)
    assert.equal(maxByEndpoint.get(otherEndpoint.id), 1)
  })
})

describe('rule proposal deduplication', () => {
  it('does not recreate or re-suggest a rejected rule for the same payload and schema fingerprints', async () => {
    const goldenSchema = {
      type: 'object', additionalProperties: false, required: ['id', 'totalAmount'],
      properties: { id: { type: 'string' }, totalAmount: { type: 'number' } },
    }
    const { store, masterKey, userA, endpoint } = await setupFixture({ goldenSchema })
    const suggestRule = async () => {
      suggestionCalls += 1
      return {
        expression: '{ "id": id, "totalAmount": total_amount }',
        explanation: 'Rename total_amount to totalAmount',
        source: 'ai' as const,
      }
    }
    let suggestionCalls = 0
    const addDriftEvent = async (key: string, id: string) => {
      const rawBody = new TextEncoder().encode(JSON.stringify({ id, total_amount: 42 }))
      const saved = await store.saveEvent({
        endpointId: endpoint.id, ownerId: userA.id, provider: 'custom', idempotencyKey: key,
        contentType: 'application/json', safeHeaders: {}, rawBody,
        rawBodySha256: sha256Hex(rawBody), authMethod: 'shared_secret',
        receivedAtIso: new Date().toISOString(),
      })
      assert.equal(saved.outcome, 'stored')
      const event = await store.findEventById(saved.eventId)
      assert.ok(event)
      return event
    }

    const first = await addDriftEvent('drift-1', 'evt_1')
    assert.equal(await processSingleEvent(first, { store, masterKey, suggestRule }), 'drift_detected')
    const proposal = (await store.listHealingRulesForOwner(userA.id))[0]
    assert.ok(proposal)
    await store.setHealingRuleStatus(proposal.id, userA.id, 'rejected', null)

    const second = await addDriftEvent('drift-2', 'evt_2')
    assert.equal(await processSingleEvent(second, { store, masterKey, suggestRule }), 'drift_detected')
    assert.equal(suggestionCalls, 1)
    assert.equal((await store.listHealingRulesForOwner(userA.id)).length, 1)
  })
})

describe('worker lease separation and crash recovery', () => {
  it('fences writes after lease expiry and checks lease ownership before starting delivery', async () => {
    const { store, masterKey, eventId } = await setupFixture()
    const claimed = await store.listDueEvents('2026-12-26T10:00:00.000Z', 1, 1000, 'worker-old')
    assert.equal(claimed.length, 1)
    const stale = claimed[0]
    await store.updateEvent(eventId, {
      status: 'delivered',
      expectedLeaseGeneration: stale.leaseGeneration,
      expectedLeaseOwner: 'worker-old',
      expectedLeaseAtIso: '2026-12-26T10:00:01.000Z',
    })
    assert.equal((await store.findEventById(eventId))?.status, 'accepted')
    assert.equal(await store.renewEventLease(
      eventId,
      'worker-old',
      '2026-12-26T10:00:01.000Z',
      30_000,
    ), false)

    let deliverCalls = 0
    store.ownsEventLease = async () => false
    const outcome = await processSingleEvent(stale, {
      store,
      masterKey,
      deliver: async () => {
        deliverCalls += 1
        return { ok: true, statusCode: 200, errorCode: null, durationMs: 1 }
      },
      nowMs: () => Date.parse('2026-12-26T10:00:00.500Z'),
    })
    assert.equal(outcome, 'skipped')
    assert.equal(deliverCalls, 0)
    assert.equal((await store.listDeliveryAttempts(eventId)).length, 0)
  })

  it('applies bounded Retry-After delta and HTTP-date values only to retryable responses', async () => {
    const now = Date.parse('2026-12-26T10:00:00.000Z')
    assert.equal(parseRetryAfterMs('120', now), 120_000)
    assert.equal(parseRetryAfterMs('9999', now), 300_000)
    assert.equal(parseRetryAfterMs('Sat, 26 Dec 2026 10:02:00 GMT', now), 120_000)
    assert.equal(parseRetryAfterMs('invalid', now), null)
    assert.equal(computeJitteredBackoffMs(2, 1000, () => 0), 1000)

    const fixture = await setupFixture()
    const result = await processDueEvents({
      store: fixture.store,
      masterKey: fixture.masterKey,
      baseRetryDelayMs: 1000,
      random: () => 0.5,
      nowMs: () => now,
      deliver: async () => ({
        ok: false,
        statusCode: 503,
        errorCode: 'http_503',
        retryAfter: 'Sat, 26 Dec 2026 10:02:00 GMT',
        durationMs: 2,
      }),
    })
    assert.equal(result.retrying, 1)
    assert.equal((await fixture.store.findEventById(fixture.eventId))?.nextAttemptAtIso,
      '2026-12-26T10:02:00.000Z')

    const permanent = await setupFixture()
    await processDueEvents({
      store: permanent.store,
      masterKey: permanent.masterKey,
      nowMs: () => now,
      deliver: async () => ({
        ok: false,
        statusCode: 400,
        errorCode: 'http_400',
        retryAfter: '120',
        durationMs: 2,
      }),
    })
    assert.equal((await permanent.store.findEventById(permanent.eventId))?.status, 'dlq')
  })

  it('keeps next_attempt_at separate from lease_expires_at and recovers crashed worker leases', async () => {
    const { store, masterKey, eventId } = await setupFixture()
    const t0 = '2026-12-26T10:00:00.000Z'

    // Worker 1 claims the event and "crashes" without updating status.
    const w1 = await store.listDueEvents(t0, 10, 30_000, 'worker-1')
    assert.equal(w1.length, 1)
    assert.equal(w1[0].nextAttemptAtIso, t0)
    assert.equal(w1[0].leaseExpiresAtIso, '2026-12-26T10:00:30.000Z')

    // Worker 2 cannot claim while lease is active (simulates restart with active lease).
    const recoveredEarly = await store.recoverExpiredLeases('2026-12-26T10:00:15.000Z')
    assert.equal(recoveredEarly, 0)
    const w2Early = await store.listDueEvents('2026-12-26T10:00:15.000Z', 10, 30_000, 'worker-2')
    assert.equal(w2Early.length, 0)

    // Lease renewal by active owner succeeds; wrong owner fails.
    assert.equal(await store.renewEventLease(eventId, 'wrong-owner', '2026-12-26T10:00:20.000Z', 30_000), false)
    assert.equal(await store.renewEventLease(eventId, 'worker-1', '2026-12-26T10:00:20.000Z', 30_000), true)
    assert.equal((await store.findEventById(eventId))?.leaseExpiresAtIso, '2026-12-26T10:00:50.000Z')

    // Still active at +35s because of renewal.
    assert.equal((await store.listDueEvents('2026-12-26T10:00:35.000Z', 10, 30_000, 'worker-2')).length, 0)

    // After renewed lease expires (+51s), startup recovery clears lease and worker 2 completes delivery.
    const recovered = await store.recoverExpiredLeases('2026-12-26T10:00:51.000Z')
    assert.equal(recovered, 1)
    const result = await processDueEvents({
      store,
      masterKey,
      leaseOwner: 'worker-2',
      deliver: async () => ({ ok: true, statusCode: 200, errorCode: null, durationMs: 4 }),
      nowMs: () => Date.parse('2026-12-26T10:00:51.000Z'),
    })
    assert.equal(result.processed, 1)
    const after = await store.findEventById(eventId)
    assert.equal(after?.status, 'delivered')
    assert.equal(after?.leaseExpiresAtIso, null)
    assert.equal(after?.leaseOwner, null)
  })

  it('prevents concurrent workers from claiming the same due event', async () => {
    const { store } = await setupFixture()
    const [a, b] = await Promise.all([
      store.listDueEvents('2026-12-26T10:00:00.000Z', 10, 30_000, 'w-a'),
      store.listDueEvents('2026-12-26T10:00:00.000Z', 10, 30_000, 'w-b'),
    ])
    assert.equal(a.length + b.length, 1)
  })

  it('isolates poison events so another tenant healthy event still delivers in the same batch', async () => {
    const { store, masterKey, userB, endpoint: epA, eventId: poisonId } = await setupFixture()
    const epBId = 'ep-worker-b'
    const epB = await store.createEndpoint({
      id: epBId,
      ownerId: userB.id,
      name: 'EP B',
      provider: 'shopify',
      targetUrl: 'https://hooks.example.com/b',
      authType: 'shared_secret',
      authConfigEncrypted: encryptSecret(
        JSON.stringify({ type: 'shared_secret', headerName: 'x-webhook-secret', secret: 's' }),
        masterKey,
        { scope: 'endpoint', id: epBId, ownerId: userB.id, purpose: 'auth_config' },
      ),
      targetSecretEncrypted: null,
      mode: 'safe',
      goldenSchema: null,
      retentionDays: 30,
      maxBodyBytes: 1024 * 1024,
    })
    const rawB = new TextEncoder().encode('{"ok":true}')
    const healthySaved = await store.saveEvent({
      endpointId: epB.id,
      ownerId: userB.id,
      provider: 'shopify',
      idempotencyKey: 'wh_b_1',
      contentType: 'application/json',
      safeHeaders: { 'x-shopify-topic': 'orders/create' },
      rawBody: rawB,
      rawBodySha256: sha256Hex(rawB),
      authMethod: 'shared_secret',
      receivedAtIso: '2026-12-26T10:00:01.000Z',
    })

    const delivered: Array<{ eventId: string; safeHeaders?: Record<string, string> }> = []
    const origFindEndpoint = store.findEndpointById.bind(store)
    store.findEndpointById = async (id) => {
      if (id === epA.id) throw new Error('corrupt_endpoint_read')
      return origFindEndpoint(id)
    }

    const res = await processDueEvents({
      store,
      masterKey,
      deliver: async (input) => {
        delivered.push({ eventId: input.eventId, safeHeaders: input.safeHeaders })
        return { ok: true, statusCode: 200, errorCode: null, durationMs: 2 }
      },
      nowMs: () => Date.parse('2026-12-26T10:00:05.000Z'),
    })

    assert.equal(res.processed, 2)
    assert.deepEqual(delivered, [
      { eventId: healthySaved.eventId, safeHeaders: { 'x-shopify-topic': 'orders/create' } },
    ])
    const poisonAfter = await store.findEventById(poisonId)
    assert.equal(poisonAfter?.status, 'retrying')
    assert.equal(poisonAfter?.leaseExpiresAtIso, null)
    assert.equal(poisonAfter?.leaseOwner, null)
    const healthyAfter = await store.findEventById(healthySaved.eventId)
    assert.equal(healthyAfter?.status, 'delivered')
  })

  it('renews leases for all remaining events in a batch while processing a slow item', async () => {
    const { store, masterKey, userA, endpoint } = await setupFixture()
    const raw2 = new TextEncoder().encode('{"id":"evt_2","totalAmount":99}')
    const second = await store.saveEvent({
      endpointId: endpoint.id,
      ownerId: userA.id,
      provider: 'custom',
      idempotencyKey: 'k2',
      contentType: 'application/json',
      safeHeaders: {},
      rawBody: raw2,
      rawBodySha256: sha256Hex(raw2),
      authMethod: 'shared_secret',
      receivedAtIso: '2026-12-26T10:00:01.000Z',
    })

    let fakeNow = Date.parse('2026-12-26T10:00:02.000Z')
    let renewedCount = 0
    const origRenewMany = store.renewEventLeases.bind(store)
    store.renewEventLeases = async (ids, owner, nowIso, leaseMs) => {
      if (ids.includes(second.eventId)) renewedCount += 1
      return origRenewMany(ids, owner, nowIso, leaseMs)
    }

    const res = await processDueEvents({
      store,
      masterKey,
      leaseMs: 1500,
      nowMs: () => fakeNow,
      deliver: async (input) => {
        if (input.eventId !== second.eventId) {
          fakeNow += 1000
          await new Promise((resolve) => setTimeout(resolve, 650))
        }
        return { ok: true, statusCode: 200, errorCode: null, durationMs: 2 }
      },
    })

    assert.equal(res.processed, 2)
    assert.ok(renewedCount >= 1, 'expected batch heartbeat to renew waiting event lease')
  })

  it('clears stale declined healDecision when replaying after fixing Golden Schema', async () => {
    const { store, masterKey, userA, endpoint, eventId } = await setupFixture({
      goldenSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['id', 'totalAmount'],
        properties: { id: { type: 'string' }, totalAmount: { type: 'string' } },
      },
    })

    const initial = await processDueEvents({
      store,
      masterKey,
      deliver: async () => ({ ok: true, statusCode: 200, errorCode: null, durationMs: 1 }),
      nowMs: () => Date.parse('2026-12-26T10:00:05.000Z'),
    })
    assert.equal(initial.processed, 1)
    assert.equal((await store.findEventById(eventId))?.status, 'drift_detected')
    assert.equal((await store.findEventById(eventId))?.healDecision?.applied, false)

    // Fix schema so payload is now valid, then replay.
    await store.updateEndpoint(endpoint.id, userA.id, {
      goldenSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['id', 'totalAmount'],
        properties: { id: { type: 'string' }, totalAmount: { type: 'number' } },
      },
    })
    const replay = await replayEvent(eventId, userA.id, {
      store,
      masterKey,
      deliver: async () => ({ ok: true, statusCode: 200, errorCode: null, durationMs: 1 }),
      nowMs: () => Date.parse('2026-12-26T10:01:00.000Z'),
    })
    assert.deepEqual(replay, { ok: true, outcome: 'delivered' })
    const after = await store.findEventById(eventId)
    assert.equal(after?.status, 'delivered')
    assert.equal(after?.healDecision, null)
    assert.equal(after?.driftSummary, null)
  })

  it('detects fenced updateEvent after delivery, increments metrics, logs warning, and preserves newer lease state', async () => {
    const { store, masterKey, eventId } = await setupFixture()
    const [claimed] = await store.listDueEvents('2026-12-26T10:00:00.000Z', 1, 30_000, 'stale-worker')
    assert.ok(claimed)

    const metrics = new MetricsRegistry()
    const logs: Array<Record<string, unknown>> = []
    const logger = {
      debug: (e: Record<string, unknown>) => logs.push(e),
      info: (e: Record<string, unknown>) => logs.push(e),
      warn: (e: Record<string, unknown>) => logs.push(e),
      error: (e: Record<string, unknown>) => logs.push(e),
    }

    const outcome = await processSingleEvent(claimed, {
      store,
      masterKey,
      metrics,
      logger: logger as never,
      nowMs: () => Date.parse('2026-12-26T10:00:05.000Z'),
      deliver: async () => {
        // Simulate lease expiration and takeover by a newer worker mid-flight before final updateEvent.
        await store.recoverExpiredLeases('2026-12-26T10:01:00.000Z')
        await store.listDueEvents('2026-12-26T10:01:00.000Z', 1, 30_000, 'fresh-worker')
        // Keep the stale recordDeliveryAttempt path passing once so we specifically exercise the post_delivery updateEvent fence.
        const origRecord = store.recordDeliveryAttempt.bind(store)
        store.recordDeliveryAttempt = async (input) => {
          store.recordDeliveryAttempt = origRecord
          return {
            id: 'attempt-stale',
            eventId: input.eventId,
            attemptNumber: input.attemptNumber,
            statusCode: input.statusCode,
            errorCode: input.errorCode,
            durationMs: input.durationMs,
            attemptedAtIso: input.attemptedAtIso,
          }
        }
        return { ok: true, statusCode: 200, errorCode: null, durationMs: 12 }
      },
    })

    assert.equal(outcome, 'skipped')
    assert.equal(metrics.getCounter('driftheal_fenced_events_total', { outcome: 'post_delivery' }), 1)
    assert.equal(metrics.getCounter('driftheal_deliveries_succeeded_total', { provider: 'custom', mode: 'safe' }), 0)
    assert.ok(logs.some((entry) => entry.operation === 'update_event' && entry.outcome === 'fenced'))

    const current = await store.findEventById(eventId)
    assert.equal(current?.status, 'accepted')
    assert.equal(current?.leaseOwner, 'fresh-worker')
    assert.equal(current?.leaseGeneration, 2)
  })
})
