import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it } from 'node:test'
import pg from 'pg'
import { createPayloadKeyRing } from '../crypto/payload.ts'
import { encryptSecret, generateMasterKey, sha256Hex } from '../crypto/secrets.ts'
import { registerStoreParitySuite } from './parity-suite.ts'
import { PostgresStore } from './postgres.ts'

const databaseUrl = process.env.DATABASE_URL
const requireLivePg = process.env.REQUIRE_LIVE_PG === '1'

if (databaseUrl) {
  registerStoreParitySuite('PostgresStore', {
    async createStore() {
      const pool = new pg.Pool({ connectionString: databaseUrl })
      const masterKey = generateMasterKey()
      const store = new PostgresStore(pool, createPayloadKeyRing(masterKey))
      return {
        store,
        masterKey,
        async cleanup() {
          await pool.end()
        },
      }
    },
  })
}

describe('PostgresStore live integration', { skip: !databaseUrl && !requireLivePg }, () => {
  it('supports encrypted payloads, atomic replay/lease concurrency, idempotency, rule versioning, tenant isolation, retention purge, and GDPR erasure', async () => {
    assert.ok(databaseUrl, 'DATABASE_URL must be set when REQUIRE_LIVE_PG=1')
    const pool = new pg.Pool({ connectionString: databaseUrl })
    const masterKey = generateMasterKey()
    const keyRing = createPayloadKeyRing(masterKey)
    const store = new PostgresStore(pool, keyRing)
    const suffix = Date.now().toString(36)

    try {
      const userA = await store.createUser({
        email: `pg-alice-${suffix}@example.com`,
        name: 'Alice PG',
        passwordHash: 'salt:hash',
      })
      const userB = await store.createUser({
        email: `pg-bob-${suffix}@example.com`,
        name: 'Bob PG',
        passwordHash: 'salt:hash',
      })
      assert.equal(userA.failOpenEnabled, true)
      assert.equal((await store.updateUserFailOpenEnabled(userA.id, false))?.failOpenEnabled, false)
      assert.equal((await store.updateUserFailOpenEnabled(userA.id, true))?.failOpenEnabled, true)

      assert.equal(await store.findEndpointById('not-a-uuid'), null)
      assert.equal(await store.findEventForOwner('not-a-uuid', userA.id), null)
      assert.equal(await store.findHealingRuleForOwner('not-a-uuid', userA.id), null)
      assert.deepEqual(
        await store.listEventsForOwner(userA.id, { endpointId: 'not-a-uuid' }),
        [],
      )

      const tokenHash = sha256Hex(`tok-${suffix}`)
      const futureIso = new Date(Date.now() + 60_000).toISOString()
      await store.createSession({ tokenHash, userId: userA.id, expiresAtIso: futureIso })
      assert.equal((await store.findSession(tokenHash, new Date().toISOString()))?.userId, userA.id)
      const expiredSessionTokenHash = sha256Hex(`expired-session-${suffix}`)
      await store.createSession({
        tokenHash: expiredSessionTokenHash,
        userId: userA.id,
        expiresAtIso: '2020-01-01T00:00:00.000Z',
      })
      assert.ok(await store.purgeExpiredSessions(new Date().toISOString()) >= 1)
      assert.equal(await store.findSession(expiredSessionTokenHash, new Date().toISOString()), null)

      const endpointId = randomUUID()
      const authEncrypted = encryptSecret(
        JSON.stringify({ type: 'shared_secret', headerName: 'x-webhook-secret', secret: 'pg-src' }),
        masterKey,
        { scope: 'endpoint', id: endpointId, ownerId: userA.id, purpose: 'auth_config' },
      )
      const targetEncrypted = encryptSecret(
        'pg-dst',
        masterKey,
        { scope: 'endpoint', id: endpointId, ownerId: userA.id, purpose: 'target_secret' },
      )
      const endpoint = await store.createEndpoint({
        id: endpointId,
        ownerId: userA.id,
        name: 'PG Orders',
        provider: 'stripe',
        targetUrl: 'https://hooks.example.com/pg',
        authType: 'shared_secret',
        authConfigEncrypted: authEncrypted,
        targetSecretEncrypted: targetEncrypted,
        mode: 'safe',
        goldenSchema: {
          type: 'object',
          additionalProperties: false,
          required: ['id', 'totalAmount'],
          properties: {
            id: { type: 'string' },
            totalAmount: { type: 'number' },
          },
        },
        retentionDays: 7,
        maxBodyBytes: 1024 * 1024,
      })

      assert.equal(await store.findEndpointForOwner(endpoint.id, userB.id), null)
      assert.equal((await store.findEndpointForOwner(endpoint.id, userA.id))?.id, endpoint.id)

      const raw = new Uint8Array(
        new TextEncoder().encode('{\n  "id": "evt_race_1",   "total_amount": 42\n}'),
      )
      const receivedAtIso = new Date().toISOString()
      const raceResults = await Promise.all(
        Array.from({ length: 5 }, () =>
          store.saveEvent({
            endpointId: endpoint.id,
            ownerId: userA.id,
            provider: 'stripe',
            idempotencyKey: `idem-${suffix}`,
            contentType: 'application/json',
            safeHeaders: { 'content-type': 'application/json' },
            rawBody: raw,
            rawBodySha256: sha256Hex(raw),
            authMethod: 'shared_secret',
            receivedAtIso,
          }),
        ),
      )

      const stored = raceResults.filter((r) => r.outcome === 'stored')
      const duplicates = raceResults.filter((r) => r.outcome === 'duplicate')
      assert.equal(stored.length, 1)
      assert.equal(duplicates.length, 4)
      const eventId = stored[0].eventId
      assert.ok(raceResults.every((r) => r.eventId === eventId))
      const conflictBody = new TextEncoder().encode('{"id":"evt_race_1","total_amount":43}')
      const conflict = await store.saveEvent({
        endpointId: endpoint.id,
        ownerId: userA.id,
        provider: 'stripe',
        idempotencyKey: `idem-${suffix}`,
        contentType: 'application/json',
        safeHeaders: {},
        rawBody: conflictBody,
        rawBodySha256: sha256Hex(conflictBody),
        authMethod: 'shared_secret',
        receivedAtIso,
      })
      assert.equal(conflict.outcome, 'conflict')
      assert.equal((await store.listEventsForOwner(userA.id, { query: `idem-${suffix}` })).length, 1)

      // Verify PostgreSQL holds ciphertext only, never plaintext.
      const rawDbRow = await pool.query(
        `SELECT raw_body, raw_body_encrypted FROM webhook_events WHERE id = $1`,
        [eventId],
      )
      assert.equal(rawDbRow.rows[0].raw_body, null)
      assert.ok(String(rawDbRow.rows[0].raw_body_encrypted).startsWith('v2:'))
      assert.ok(!String(rawDbRow.rows[0].raw_body_encrypted).includes('evt_race_1'))

      const persisted = await store.findEventForOwner(eventId, userA.id)
      assert.ok(persisted)
      assert.deepEqual(persisted.rawBody, raw)
      assert.equal(await store.findEventForOwner(eventId, userB.id), null)

      // Concurrent worker claims on the same event must succeed for exactly one worker.
      const claimNowIso = new Date(Date.now() + 1000).toISOString()
      const [w1, w2] = await Promise.all([
        store.listDueEvents(claimNowIso, 10, 30_000, 'pg-worker-1'),
        store.listDueEvents(claimNowIso, 10, 30_000, 'pg-worker-2'),
      ])
      assert.equal(w1.length + w2.length, 1)
      const activeOwner = (w1[0] ?? w2[0]).leaseOwner!

      // Renewal works only for the active lease owner.
      assert.equal(await store.renewEventLease(eventId, 'wrong-owner', claimNowIso, 30_000), false)
      assert.equal(await store.renewEventLease(eventId, activeOwner, claimNowIso, 30_000), true)
      assert.equal(await store.renewEventLeases([eventId], activeOwner, claimNowIso, 30_000), 1)
      assert.ok(await store.findNextDueEventAt(claimNowIso))
      assert.ok(await store.countQueueEvents() >= 1)
      assert.ok(await store.countDlqEvents() >= 0)
      const fencedResult = await store.updateEvent(eventId, {
        status: 'delivered',
        expectedLeaseGeneration: (w1[0] ?? w2[0]).leaseGeneration,
        expectedLeaseOwner: activeOwner,
        expectedLeaseAtIso: new Date(Date.parse(claimNowIso) + 31_000).toISOString(),
      })
      assert.equal(fencedResult, 'fenced')
      assert.equal((await store.findEventById(eventId))?.status, 'accepted')

      // Atomic password reset attempt counter caps parallel guesses at 5.
      await store.createPasswordResetCode({
        userId: userA.id,
        codeHash: sha256Hex(`${userA.id}:654321`),
        expiresAtIso: new Date(Date.now() + 600_000).toISOString(),
      })
      const resetOutcomes = await Promise.all(
        Array.from({ length: 8 }, () =>
          store.consumePasswordResetAttempt(
            userA.id,
            sha256Hex(`${userA.id}:000000`),
            new Date().toISOString(),
            5,
          ),
        ),
      )
      assert.equal(resetOutcomes.filter((r) => r === 'invalid').length, 5)
      assert.equal(resetOutcomes.filter((r) => r === 'not_found').length, 3)

      // Replay while leased must return busy.
      const busyReplay = await store.claimEventForReplay(eventId, userA.id, claimNowIso, 30_000, 'replay-1')
      assert.deepEqual(busyReplay, { outcome: 'busy' })

      // Recover after lease expires, then race two concurrent replays: only one wins.
      const afterLeaseIso = new Date(Date.parse(claimNowIso) + 60_000).toISOString()
      assert.ok((await store.recoverExpiredLeases(afterLeaseIso)) >= 1)

      // Approving a rule requeues matching drift_detected events atomically.
      await store.updateEvent(eventId, {
        status: 'drift_detected',
        schemaFingerprint: 'fp-requeue',
        leaseExpiresAtIso: null,
        leaseOwner: null,
      })
      assert.equal(
        await store.requeueDriftedEventsForRule(
          endpoint.id,
          userA.id,
          'fp-requeue',
          afterLeaseIso,
        ),
        1,
      )
      assert.equal((await store.findEventById(eventId))?.status, 'accepted')

      await store.updateEvent(eventId, { status: 'drift_detected', leaseExpiresAtIso: null, leaseOwner: null })
      const queued = await Promise.all([
        store.queueEventForReplay(eventId, userA.id, afterLeaseIso, ['dlq', 'drift_detected']),
        store.queueEventForReplay(eventId, userA.id, afterLeaseIso, ['dlq', 'drift_detected']),
      ])
      assert.equal(queued.filter((outcome) => outcome === 'queued').length, 1)
      assert.equal(queued.filter((outcome) => outcome === 'not_replayable').length, 1)

      const [r1, r2] = await Promise.all([
        store.claimEventForReplay(eventId, userA.id, afterLeaseIso, 30_000, 'replay-a'),
        store.claimEventForReplay(eventId, userA.id, afterLeaseIso, 30_000, 'replay-b'),
      ])
      assert.equal([r1, r2].filter((r) => r.outcome === 'claimed').length, 1)
      assert.equal([r1, r2].filter((r) => r.outcome === 'busy').length, 1)

      const ruleV1 = await store.createHealingRule({
        endpointId: endpoint.id,
        ownerId: userA.id,
        schemaFingerprint: 'fp-1',
        jsonataExpression: '{ "id": id, "totalAmount": total_amount }',
        explanation: 'v1',
        sampleDiffMasked: [],
        status: 'proposed',
      })
      const ruleV2 = await store.createHealingRule({
        endpointId: endpoint.id,
        ownerId: userA.id,
        schemaFingerprint: 'fp-1',
        jsonataExpression: '{ "id": id, "totalAmount": $number(total_amount) }',
        explanation: 'v2',
        sampleDiffMasked: [],
        status: 'proposed',
      })
      assert.equal(ruleV1.version, 1)
      assert.equal(ruleV2.version, 2)

      await store.setHealingRuleStatus(ruleV1.id, userA.id, 'approved', userA.id)
      assert.equal((await store.findApprovedRule(endpoint.id, 'fp-1'))?.id, ruleV1.id)

      await store.setHealingRuleStatus(ruleV2.id, userA.id, 'approved', userA.id)
      assert.equal((await store.findApprovedRule(endpoint.id, 'fp-1'))?.id, ruleV2.id)
      assert.equal((await store.findHealingRuleForOwner(ruleV1.id, userA.id))?.status, 'superseded')

      await store.incrementRuleUsage(ruleV2.id)
      assert.equal((await store.findHealingRuleForOwner(ruleV2.id, userA.id))?.usageCount, 1)

      await store.recordDeliveryAttempt({
        eventId,
        attemptNumber: 1,
        statusCode: 200,
        errorCode: null,
        durationMs: 42,
        attemptedAtIso: new Date().toISOString(),
      })
      const attempts = await store.listDeliveryAttempts(eventId)
      assert.equal(attempts.length, 1)
      assert.equal(attempts[0].statusCode, 200)

      await store.updateEvent(eventId, {
        status: 'delivered',
        transformedBody: { id: 'evt_race_1', totalAmount: 42 },
        ruleId: ruleV2.id,
        attemptCount: 1,
        nextAttemptAtIso: null,
        leaseExpiresAtIso: null,
        leaseOwner: null,
      })

      // Verify transformed_body is encrypted at rest and decrypted on read.
      const transformedDbRow = await pool.query(
        `SELECT transformed_body, transformed_body_encrypted FROM webhook_events WHERE id = $1`,
        [eventId],
      )
      assert.equal(transformedDbRow.rows[0].transformed_body, null)
      assert.ok(String(transformedDbRow.rows[0].transformed_body_encrypted).startsWith('v2:'))
      assert.deepEqual(
        (await store.findEventForOwner(eventId, userA.id))?.transformedBody,
        { id: 'evt_race_1', totalAmount: 42 },
      )

      // Legacy plaintext row compatibility check.
      const legacyRow = await pool.query(
        `INSERT INTO webhook_events (
           id, endpoint_id, owner_id, provider, content_type, safe_headers,
           raw_body, raw_body_sha256, transformed_body, auth_method, status,
           received_at, expires_at
         ) VALUES (
           gen_random_uuid(), $1, $2, 'stripe', 'application/json', '{}'::jsonb,
           $3, $4, $5::jsonb, 'shared_secret', 'delivered',
           now(), now() + interval '7 days'
         ) RETURNING id`,
        [
          endpoint.id,
          userA.id,
          Buffer.from(raw),
          sha256Hex(raw),
          JSON.stringify({ id: 'evt_legacy', totalAmount: 42 }),
        ],
      )
      const legacyEvent = await store.findEventById(String(legacyRow.rows[0].id))
      assert.deepEqual(legacyEvent?.rawBody, raw)
      assert.deepEqual(legacyEvent?.transformedBody, { id: 'evt_legacy', totalAmount: 42 })

      const expiredEv = await store.saveEvent({
        endpointId: endpoint.id,
        ownerId: userA.id,
        provider: 'stripe',
        idempotencyKey: `exp-${suffix}`,
        contentType: 'application/json',
        safeHeaders: {},
        rawBody: raw,
        rawBodySha256: sha256Hex(raw),
        authMethod: 'shared_secret',
        receivedAtIso: '2020-01-01T00:00:00.000Z',
      })
      const purged = await store.purgeExpiredEvents(new Date().toISOString())
      assert.ok(purged >= 1)
      const purgedRaw = await pool.query(
        `SELECT raw_body, raw_body_encrypted, transformed_body, transformed_body_encrypted
         FROM webhook_events WHERE id = $1`,
        [expiredEv.eventId],
      )
      assert.equal(purgedRaw.rows[0].raw_body, null)
      assert.equal(purgedRaw.rows[0].raw_body_encrypted, null)
      assert.equal(purgedRaw.rows[0].transformed_body, null)
      assert.equal(purgedRaw.rows[0].transformed_body_encrypted, null)

      const userARef = sha256Hex(userA.id)
      const erased = await store.eraseUserAccount(userA.id, userARef, new Date().toISOString())
      assert.equal(erased, true)

      const erasedUser = await store.findUserById(userA.id)
      assert.equal(erasedUser?.email, null)
      assert.equal(erasedUser?.name, null)
      assert.equal(erasedUser?.passwordHash, null)
      assert.ok(erasedUser?.erasedAtIso)
      assert.equal(await store.findSession(tokenHash, new Date().toISOString()), null)

      const erasedEndpoint = await store.findEndpointById(endpoint.id)
      assert.equal(erasedEndpoint?.active, false)
      assert.equal(erasedEndpoint?.authConfigEncrypted, null)
      assert.equal(erasedEndpoint?.targetSecretEncrypted, null)
      assert.equal(erasedEndpoint?.name, 'Deleted endpoint')
      assert.equal(erasedEndpoint?.targetUrl, 'https://deleted.invalid/')
      assert.equal(erasedEndpoint?.goldenSchema, null)

      const erasedEvent = await store.findEventById(eventId)
      assert.equal(erasedEvent?.status, 'erased')
      assert.equal(erasedEvent?.rawBody.byteLength, 0)
      assert.equal(erasedEvent?.transformedBody, null)

      const audits = await store.listAuditLogs({ userRef: userARef })
      assert.ok(audits.some((a) => a.action === 'account.erased' && a.userRef === userARef))

      // Verify PostgreSQL CHECK constraints enforce max_body_bytes and event status.
      await assert.rejects(
        () => pool.query(`UPDATE endpoints SET max_body_bytes = 99999999 WHERE id = $1`, [endpoint.id]),
        (err: unknown) => typeof err === 'object' && err !== null && (err as { code?: string }).code === '23514',
      )
      await assert.rejects(
        () => pool.query(`UPDATE webhook_events SET status = 'valid' WHERE id = $1`, [eventId]),
        (err: unknown) => typeof err === 'object' && err !== null && (err as { code?: string }).code === '23514',
      )
    } finally {
      await pool.end()
    }
  })
})
