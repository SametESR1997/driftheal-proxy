import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import pg from 'pg'
import { encryptSecret, generateMasterKey, sha256Hex } from '../crypto/secrets.ts'
import { PostgresStore } from './postgres.ts'

const databaseUrl = process.env.DATABASE_URL

describe('PostgresStore live integration', { skip: !databaseUrl }, () => {
  it('supports BYTEA raw bodies, concurrent idempotency, rule versioning, tenant isolation, retention purge, and GDPR erasure', async () => {
    const pool = new pg.Pool({ connectionString: databaseUrl })
    const store = new PostgresStore(pool)
    const masterKey = generateMasterKey()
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

      const authEncrypted = encryptSecret(
        JSON.stringify({ type: 'shared_secret', headerName: 'x-webhook-secret', secret: 'pg-src' }),
        masterKey,
      )
      const targetEncrypted = encryptSecret('pg-dst', masterKey)
      const endpoint = await store.createEndpoint({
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

      const persisted = await store.findEventForOwner(eventId, userA.id)
      assert.ok(persisted)
      assert.deepEqual(persisted.rawBody, raw)
      assert.equal(await store.findEventForOwner(eventId, userB.id), null)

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
      })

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
      const purgedRow = await store.findEventById(expiredEv.eventId)
      assert.equal(purgedRow?.status, 'erased')
      assert.equal(purgedRow?.rawBody.byteLength, 0)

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

      const erasedEvent = await store.findEventById(eventId)
      assert.equal(erasedEvent?.status, 'erased')
      assert.equal(erasedEvent?.rawBody.byteLength, 0)
      assert.equal(erasedEvent?.transformedBody, null)

      const audits = await store.listAuditLogs()
      assert.ok(audits.some((a) => a.action === 'account.erased' && a.userRef === userARef))
    } finally {
      await pool.end()
    }
  })
})
