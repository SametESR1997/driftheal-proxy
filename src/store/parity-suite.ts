import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it } from 'node:test'
import { encryptSecret, sha256Hex } from '../crypto/secrets.ts'
import { LAST_SEEN_UPDATE_INTERVAL_MS, MAX_ENDPOINTS_PER_OWNER, type DriftHealStore } from './types.ts'

export interface ParityHarness {
  createStore(): Promise<{ store: DriftHealStore; masterKey: Buffer; cleanup(): Promise<void> }>
}

export function registerStoreParitySuite(name: string, harness: ParityHarness): void {
  describe(`Store parity (${name})`, () => {
    it('enforces user CRUD, duplicate email error, session throttling, and idle/absolute expiry', async () => {
      const { store, cleanup } = await harness.createStore()
      const suffix = randomUUID().slice(0, 8)
      try {
        const email = `parity-user-${suffix}@example.com`
        const user = await store.createUser({ email, name: 'Parity User', passwordHash: 's:h' })
        assert.equal(user.email, email)
        assert.equal(user.failOpenEnabled, true)
        await assert.rejects(
          () => store.createUser({ email, name: 'Dup', passwordHash: 's:h' }),
          /email_already_exists/,
        )
        assert.equal((await store.updateUserFailOpenEnabled(user.id, false))?.failOpenEnabled, false)
        assert.equal((await store.updateUserLocale(user.id, 'de'))?.locale, 'de')

        const t0 = Date.parse('2027-01-01T10:00:00.000Z')
        const tokHash = sha256Hex(`sess-${suffix}`)
        await store.createSession({
          tokenHash: tokHash,
          userId: user.id,
          createdAtIso: new Date(t0).toISOString(),
          expiresAtIso: new Date(t0 + 7 * 86_400_000).toISOString(),
          deviceLabel: 'ParityBrowser',
        })
        // Within 60s threshold: lastSeenAtIso must not churn.
        const s1 = await store.findSession(tokHash, new Date(t0 + 15_000).toISOString())
        assert.equal(s1?.lastSeenAtIso, new Date(t0).toISOString())
        // At/after 60s threshold: lastSeenAtIso advances.
        const s2 = await store.findSession(tokHash, new Date(t0 + LAST_SEEN_UPDATE_INTERVAL_MS).toISOString())
        assert.equal(s2?.lastSeenAtIso, new Date(t0 + LAST_SEEN_UPDATE_INTERVAL_MS).toISOString())
        // After 60 min idle: session expires.
        assert.equal(await store.findSession(tokHash, new Date(t0 + 61 * 60_000).toISOString()), null)
      } finally {
        await cleanup()
      }
    })

    it('throttles API token lastUsedAtIso writes and supports read-only heartbeat lookups', async () => {
      const { store, cleanup } = await harness.createStore()
      const suffix = randomUUID().slice(0, 8)
      try {
        const user = await store.createUser({ email: `parity-tok-${suffix}@example.com`, name: 'Tok', passwordHash: 's:h' })
        const hash = sha256Hex(`dhp-parity-${suffix}`)
        const t0 = Date.parse('2027-01-01T12:00:00.000Z')
        await store.createApiToken({
          ownerId: user.id,
          tokenHash: hash,
          prefix: 'dhp_parity12',
          scopes: ['tunnels:open', 'events:read'],
          expiresAtIso: new Date(t0 + 86_400_000).toISOString(),
        })
        // Heartbeat lookup must not set lastUsedAtIso.
        const hb = await store.findApiToken(hash, new Date(t0).toISOString(), { touchLastUsed: false })
        assert.ok(hb)
        assert.equal(hb.lastUsedAtIso, null)

        // Real API call sets lastUsedAtIso.
        const used1 = await store.findApiToken(hash, new Date(t0).toISOString())
        assert.equal(used1?.lastUsedAtIso, new Date(t0).toISOString())

        // Call within 60s does not rewrite lastUsedAtIso.
        const used2 = await store.findApiToken(hash, new Date(t0 + 30_000).toISOString())
        assert.equal(used2?.lastUsedAtIso, new Date(t0).toISOString())

        // Call at 60s advances lastUsedAtIso.
        const used3 = await store.findApiToken(hash, new Date(t0 + LAST_SEEN_UPDATE_INTERVAL_MS).toISOString())
        assert.equal(used3?.lastUsedAtIso, new Date(t0 + LAST_SEEN_UPDATE_INTERVAL_MS).toISOString())

        assert.equal(await store.revokeApiToken(used1!.id, user.id, new Date(t0 + 120_000).toISOString()), true)
        assert.equal(await store.findApiToken(hash, new Date(t0 + 121_000).toISOString()), null)
      } finally {
        await cleanup()
      }
    })

    it('returns updated, fenced, and not_found consistently from updateEvent and matches rule ordering', async () => {
      const { store, masterKey, cleanup } = await harness.createStore()
      const suffix = randomUUID().slice(0, 8)
      try {
        const userA = await store.createUser({ email: `parity-ev-a-${suffix}@example.com`, name: 'A', passwordHash: 's:h' })
        const userB = await store.createUser({ email: `parity-ev-b-${suffix}@example.com`, name: 'B', passwordHash: 's:h' })
        const epId = randomUUID()
        const ep = await store.createEndpoint({
          id: epId,
          ownerId: userA.id,
          name: 'Parity EP',
          provider: 'stripe',
          targetUrl: 'https://hooks.example.com/parity',
          authType: 'shared_secret',
          authConfigEncrypted: encryptSecret('{"type":"shared_secret","headerName":"x-s","secret":"s"}', masterKey, {
            scope: 'endpoint', id: epId, ownerId: userA.id, purpose: 'auth_config',
          }),
          targetSecretEncrypted: null,
          mode: 'safe',
          goldenSchema: null,
          retentionDays: 7,
          maxBodyBytes: 65_536,
        })
        assert.equal(await store.findEndpointForOwner(ep.id, userB.id), null)

        const raw = new TextEncoder().encode('{"ok":true}')
        const t0 = '2027-01-01T00:00:00.000Z'
        const saved = await store.saveEvent({
          endpointId: ep.id,
          ownerId: userA.id,
          provider: 'stripe',
          idempotencyKey: `idem-parity-${suffix}`,
          contentType: 'application/json',
          safeHeaders: {},
          rawBody: raw,
          rawBodySha256: sha256Hex(raw),
          authMethod: 'shared_secret',
          receivedAtIso: t0,
        })
        assert.equal(saved.outcome, 'stored')

        // Missing event returns not_found.
        assert.equal(await store.updateEvent(randomUUID(), { status: 'delivered' }), 'not_found')

        // Claim event and test fence enforcement.
        const [claimed] = await store.listDueEvents('2027-01-01T00:00:01.000Z', 10, 30_000, 'owner-1')
        assert.equal(claimed.id, saved.eventId)
        assert.equal(await store.updateEvent(claimed.id, {
          status: 'delivered',
          expectedLeaseGeneration: claimed.leaseGeneration,
          expectedLeaseOwner: 'wrong-owner',
          expectedLeaseAtIso: '2027-01-01T00:00:02.000Z',
        }), 'fenced')
        assert.equal(await store.updateEvent(claimed.id, {
          status: 'delivered',
          expectedLeaseGeneration: claimed.leaseGeneration,
          expectedLeaseOwner: 'owner-1',
          expectedLeaseAtIso: '2027-01-01T01:00:00.000Z',
        }), 'fenced')
        assert.equal((await store.findEventById(claimed.id))?.status, 'accepted')

        assert.equal(await store.updateEvent(claimed.id, {
          status: 'drift_detected',
          schemaFingerprint: 'fp-parity',
          leaseExpiresAtIso: null,
          leaseOwner: null,
          expectedLeaseGeneration: claimed.leaseGeneration,
          expectedLeaseOwner: 'owner-1',
          expectedLeaseAtIso: '2027-01-01T00:00:02.000Z',
        }), 'updated')

        // Pending and rejected rule lookup must return highest version in both stores.
        const p1 = await store.createHealingRule({
          endpointId: ep.id, ownerId: userA.id, schemaFingerprint: 'fp-ord',
          jsonataExpression: '{}', explanation: 'v1', sampleDiffMasked: [], status: 'proposed',
        })
        const p2 = await store.createHealingRule({
          endpointId: ep.id, ownerId: userA.id, schemaFingerprint: 'fp-ord',
          jsonataExpression: '{}', explanation: 'v2', sampleDiffMasked: [], status: 'proposed',
        })
        assert.ok(p2.version > p1.version)
        assert.equal((await store.findPendingRuleByFingerprint(ep.id, 'fp-ord'))?.id, p2.id)

        await store.setHealingRuleStatus(p1.id, userA.id, 'rejected', null)
        await store.setHealingRuleStatus(p2.id, userA.id, 'rejected', null)
        assert.equal((await store.findRejectedRuleByFingerprint(ep.id, 'fp-ord'))?.id, p2.id)

        // Audit log filtering and pagination.
        const refA = sha256Hex(userA.id)
        const refB = sha256Hex(userB.id)
        await store.recordAudit({ userRef: refA, action: 'parity.alpha', resourceType: 'test', resourceId: 'r1' })
        await store.recordAudit({ userRef: refA, action: 'parity.beta', resourceType: 'test', resourceId: 'r2' })
        await store.recordAudit({ userRef: refB, action: 'parity.alpha', resourceType: 'test', resourceId: 'r3' })

        const onlyA = await store.listAuditLogs({ userRef: refA })
        assert.equal(onlyA.length, 2)
        assert.ok(onlyA.every((entry) => entry.userRef === refA))
        const onlyAction = await store.listAuditLogs({ userRef: refA, action: 'parity.alpha' })
        assert.equal(onlyAction.length, 1)
        const paged = await store.listAuditLogs({ userRef: refA, limit: 1, offset: 1 })
        assert.equal(paged.length, 1)

        // Strict owner scoping on purgeExpiredEventsForOwner.
        const oldRaw = new TextEncoder().encode('{"old":1}')
        const oldEvA = await store.saveEvent({
          endpointId: ep.id, ownerId: userA.id, provider: 'stripe', idempotencyKey: `old-a-${suffix}`,
          contentType: 'application/json', safeHeaders: {}, rawBody: oldRaw, rawBodySha256: sha256Hex(oldRaw),
          authMethod: 'shared_secret', receivedAtIso: '2020-01-01T00:00:00.000Z',
        })
        assert.equal(await store.purgeExpiredEventsForOwner(userB.id, '2027-01-02T00:00:00.000Z'), 0)
        assert.notEqual((await store.findEventById(oldEvA.eventId))?.status, 'erased')
        assert.equal(await store.purgeExpiredEventsForOwner(userA.id, '2027-01-02T00:00:00.000Z'), 1)
        const erasedEv = await store.findEventById(oldEvA.eventId)
        assert.equal(erasedEv?.status, 'erased')
        assert.equal(erasedEv?.contentType, null)

        // Endpoint pagination/list sanity + erasure parity.
        assert.ok((await store.listEndpointsByOwner(userA.id)).length <= MAX_ENDPOINTS_PER_OWNER)
        assert.equal(await store.eraseUserAccount(userA.id, refA, '2027-01-03T00:00:00.000Z'), true)
        const erasedUser = await store.findUserById(userA.id)
        assert.equal(erasedUser?.totpLastCounter, -1)
        assert.equal(erasedUser?.email, null)
      } finally {
        await cleanup()
      }
    })
  })
}
