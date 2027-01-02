import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createPayloadKeyRing, decryptPayloadBytes, encryptPayloadBytes } from '../crypto/payload.ts'
import { generateMasterKey } from '../crypto/secrets.ts'
import { PostgresStore, type PgQueryable } from './postgres.ts'

describe('PostgresStore SQL contract', () => {
  it('dead-letters only the undecryptable leased row and continues processing the batch', async () => {
    const key = generateMasterKey()
    const keyRing = createPayloadKeyRing(key)
    const ownerId = '00000000-0000-4000-8000-000000000001'
    const goodId = '00000000-0000-4000-8000-000000000002'
    const badId = '00000000-0000-4000-8000-000000000003'
    const goodBody = new TextEncoder().encode('{"event":"good"}')
    const makeRow = (id: string, encrypted: string) => ({
      id, owner_id: ownerId, endpoint_id: '00000000-0000-4000-8000-000000000004',
      provider: 'custom', idempotency_key: id, content_type: 'application/json', safe_headers: {},
      raw_body_encrypted: encrypted, raw_body: null, raw_body_sha256: 'hash',
      transformed_body_encrypted: null, transformed_body: null, schema_fingerprint: null,
      drift_summary: null, rule_id: null, heal_decision: null, auth_method: 'shared_secret',
      status: 'accepted', attempt_count: 0, next_attempt_at: null,
      lease_expires_at: new Date('2027-01-01T00:01:00.000Z'), lease_owner: 'worker-a',
      lease_generation: 1, last_error: null, received_at: new Date('2027-01-01T00:00:00.000Z'),
      expires_at: new Date('2027-02-01T00:00:00.000Z'), erased_at: null,
    })
    const rows = [
      makeRow(badId, 'v2:corrupt'),
      makeRow(goodId, encryptPayloadBytes(goodBody, { eventId: goodId, ownerId, kind: 'raw_body' }, keyRing)),
    ]
    const calls: Array<{ text: string; values: unknown[] }> = []
    const fakePool: PgQueryable = {
      async query(text, values = []) {
        calls.push({ text, values })
        if (text.includes('WITH due AS')) return { rows, rowCount: rows.length }
        return { rows: [], rowCount: 1 }
      },
    }
    const store = new PostgresStore(fakePool, keyRing)

    const due = await store.listDueEvents('2027-01-01T00:00:00.000Z', 25, 60_000, 'worker-a')
    assert.deepEqual(due.map((event) => event.id), [goodId])
    assert.ok(calls.some((call) => call.text.includes("status = 'dlq'") && call.text.includes("last_error = 'payload_decryption_failed'")))
    assert.ok(calls.some((call) => call.values[0] === badId))
  })

  it('returns healthy event rows when a listed event payload cannot be decrypted', async () => {
    const keyRing = createPayloadKeyRing(generateMasterKey())
    const ownerId = '00000000-0000-4000-8000-000000000011'
    const badId = '00000000-0000-4000-8000-000000000012'
    const goodId = '00000000-0000-4000-8000-000000000013'
    const makeRow = (id: string, encrypted: string) => ({
      id, owner_id: ownerId, endpoint_id: '00000000-0000-4000-8000-000000000014',
      provider: 'custom', idempotency_key: id, content_type: 'application/json', safe_headers: {},
      raw_body_encrypted: encrypted, raw_body: null, raw_body_sha256: 'hash',
      transformed_body_encrypted: null, transformed_body: null, schema_fingerprint: null,
      drift_summary: null, rule_id: null, heal_decision: null, auth_method: 'shared_secret',
      status: 'accepted', attempt_count: 0, next_attempt_at: null,
      lease_expires_at: null, lease_owner: null, lease_generation: 0, last_error: null,
      received_at: new Date('2027-01-01T00:00:00.000Z'),
      expires_at: new Date('2027-02-01T00:00:00.000Z'), erased_at: null,
    })
    const goodBody = new TextEncoder().encode('{"event":"still_listed"}')
    const rows = [
      makeRow(badId, 'v2:corrupt'),
      makeRow(goodId, encryptPayloadBytes(goodBody, { eventId: goodId, ownerId, kind: 'raw_body' }, keyRing)),
    ]
    const fakePool: PgQueryable = {
      async query(text) {
        if (text.includes('SELECT * FROM webhook_events')) return { rows, rowCount: rows.length }
        return { rows: [], rowCount: 1 }
      },
    }
    const store = new PostgresStore(fakePool, keyRing)

    const events = await store.listEventsForOwner(ownerId)
    assert.equal(events.length, 2)
    assert.equal(events.find((event) => event.id === badId)?.status, 'dlq')
    assert.equal(events.find((event) => event.id === badId)?.rawBody.byteLength, 0)
    assert.equal(events.find((event) => event.id === badId)?.lastError, 'payload_decryption_failed')
    assert.deepEqual(events.find((event) => event.id === goodId)?.rawBody, goodBody)
  })

  it('scopes expired-event purge SQL to the requesting owner', async () => {
    const calls: Array<{ text: string; values: unknown[] }> = []
    const fakePool: PgQueryable = {
      async query(text, values = []) {
        calls.push({ text, values })
        return { rows: [], rowCount: 2 }
      },
    }
    const ownerId = '00000000-0000-4000-8000-000000000021'
    const store = new PostgresStore(fakePool, createPayloadKeyRing(generateMasterKey()))

    assert.equal(await store.purgeExpiredEventsForOwner(ownerId, '2027-01-01T00:00:00.000Z'), 2)
    assert.match(calls[0].text, /WHERE owner_id = \$1 AND status <> 'erased' AND expires_at <= \$2::timestamptz/)
    assert.deepEqual(calls[0].values, [ownerId, '2027-01-01T00:00:00.000Z'])
  })

  it('checks the endpoint quota while locking the account row', async () => {
    const calls: Array<{ text: string; values: unknown[] }> = []
    const fakePool: PgQueryable = {
      async query(text, values = []) {
        calls.push({ text, values })
        if (text.includes('SELECT id FROM users')) return { rows: [{ id: values[0] }], rowCount: 1 }
        if (text.includes('COUNT(*)')) return { rows: [{ endpoint_count: 20 }], rowCount: 1 }
        return { rows: [], rowCount: 0 }
      },
    }
    const store = new PostgresStore(fakePool, createPayloadKeyRing(generateMasterKey()))
    await assert.rejects(
      () => store.createEndpoint({
        ownerId: '00000000-0000-4000-8000-000000000001',
        name: 'Over quota',
        provider: 'custom',
        targetUrl: 'https://hooks.example.com/quota',
        authType: 'shared_secret',
        authConfigEncrypted: 'encrypted',
        targetSecretEncrypted: null,
        mode: 'safe',
        goldenSchema: null,
        retentionDays: 30,
        maxBodyBytes: 1024 * 1024,
      }),
      /endpoint_limit_reached/,
    )
    assert.ok(calls[0].text.includes('FOR UPDATE'))
    assert.ok(calls[1].text.includes('COUNT(*)'))
    assert.equal(calls.some((call) => call.text.includes('INSERT INTO endpoints')), false)
  })

  it('serializes session creation on the user row and enforces the active-session cap', async () => {
    const calls: Array<{ text: string; values: unknown[] }> = []
    const fakePool: PgQueryable = {
      async query(text, values = []) {
        calls.push({ text, values })
        return { rows: [], rowCount: 1 }
      },
    }
    const store = new PostgresStore(fakePool, createPayloadKeyRing(generateMasterKey()))
    await store.createSession({
      tokenHash: 'hash', userId: '00000000-0000-4000-8000-000000000001',
      createdAtIso: '2027-01-01T00:00:00.000Z', expiresAtIso: '2027-01-08T00:00:00.000Z',
    })
    assert.equal(calls.length, 4)
    assert.match(calls[0].text, /SELECT id FROM users .*FOR UPDATE/)
    assert.match(calls[1].text, /last_seen_at <= .*interval '60 minutes'/)
    assert.match(calls[2].text, /INSERT INTO sessions/)
    assert.match(calls[3].text, /ORDER BY last_seen_at DESC.*OFFSET \$2/s)
    assert.equal(calls[3].values[1], 10)
  })

  it('changes the password and revokes sessions and API tokens in one transaction', async () => {
    const calls: Array<{ text: string; values: unknown[] }> = []
    const fakePool: PgQueryable = {
      async query(text, values = []) {
        calls.push({ text, values })
        return { rows: [], rowCount: 1 }
      },
    }
    const store = new PostgresStore(fakePool, createPayloadKeyRing(generateMasterKey()))
    await store.updateUserPasswordAndRevokeSessions('00000000-0000-4000-8000-000000000001', 'salt:hash')
    assert.equal(calls.length, 3)
    assert.match(calls[0].text, /UPDATE users SET password_hash/)
    assert.match(calls[1].text, /DELETE FROM sessions/)
    assert.match(calls[2].text, /DELETE FROM api_tokens/)
  })

  it('encrypts raw payloads with AES-256-GCM AAD, uses ON CONFLICT idempotency, and clears both legacy and encrypted columns on erasure', async () => {
    const keyRing = createPayloadKeyRing(generateMasterKey())
    const calls: Array<{ text: string; values: unknown[] }> = []
    const fakePool: PgQueryable = {
      async query(text, values = []) {
        calls.push({ text, values })
        if (text.includes('INSERT INTO webhook_events')) {
          return { rows: [{ id: String(values[0]) }], rowCount: 1 }
        }
        if (text.includes('UPDATE users')) {
          return { rows: [], rowCount: 1 }
        }
        return { rows: [], rowCount: 0 }
      },
    }

    const store = new PostgresStore(fakePool, keyRing)
    const raw = new Uint8Array([123, 34, 97, 34, 58, 49, 125])
    const saved = await store.saveEvent({
      endpointId: 'ep-1',
      ownerId: 'usr-1',
      provider: 'stripe',
      idempotencyKey: 'evt_1',
      contentType: 'application/json',
      safeHeaders: { 'content-type': 'application/json' },
      rawBody: raw,
      rawBodySha256: 'deadbeef',
      authMethod: 'stripe_signature',
      receivedAtIso: '2026-12-25T00:00:00.000Z',
    })

    assert.equal(saved.outcome, 'stored')
    assert.ok(calls[0].text.includes('ON CONFLICT (endpoint_id, idempotency_key)'))
    assert.ok(calls[0].text.includes('raw_body_encrypted'))
    const encrypted = String(calls[0].values[7])
    assert.ok(encrypted.startsWith('v2:'))
    assert.deepEqual(
      decryptPayloadBytes(encrypted, { eventId: saved.eventId, ownerId: 'usr-1', kind: 'raw_body' }, keyRing),
      raw,
    )

    calls.length = 0
    const erased = await store.eraseUserAccount(
      '00000000-0000-4000-8000-000000000001',
      'hash-1',
      '2026-12-25T01:00:00.000Z',
    )
    assert.equal(erased, true)
    assert.ok(calls.some((c) => c.text.includes('email = NULL') && c.text.includes('name = NULL')))
    assert.ok(calls.some((c) => c.text.includes("target_url = 'https://deleted.invalid/'") && c.text.includes('golden_schema = NULL')))
    assert.ok(calls.some((c) => c.text.includes('DELETE FROM healing_rules WHERE owner_id = $1')))
    assert.ok(calls.some((c) => c.text.includes("safe_headers = '{}'::jsonb, idempotency_key = NULL")))
    assert.ok(calls.some((c) => c.text.includes('UPDATE webhook_events SET rule_id = NULL')))
    assert.ok(
      calls.some(
        (c) =>
          c.text.includes('raw_body = NULL') &&
          c.text.includes('raw_body_encrypted = NULL') &&
          c.text.includes('transformed_body = NULL') &&
          c.text.includes('transformed_body_encrypted = NULL'),
      ),
    )
    const audits = calls.some((c) => c.text.includes('INSERT INTO audit_logs'))
    assert.ok(audits)

    calls.length = 0
    await store.purgeExpiredSessions('2026-12-25T02:00:00.000Z')
    assert.ok(calls[0].text.includes('DELETE FROM sessions WHERE expires_at <= $1::timestamptz'))
  })

  it('maps PostgreSQL unique violation 23505 to email_already_exists', async () => {
    const fakePool: PgQueryable = {
      async query() {
        const err = Object.assign(new Error('duplicate key'), { code: '23505' })
        throw err
      },
    }
    const store = new PostgresStore(fakePool, createPayloadKeyRing(generateMasterKey()))
    await assert.rejects(
      () => store.createUser({ email: 'dup@example.com', name: 'Dup', passwordHash: 'a:b' }),
      /email_already_exists/,
    )
  })

  it('builds tenant-scoped ID/idempotency search and adds lease generation, owner, and expiry fences', async () => {
    const calls: Array<{ text: string; values: unknown[] }> = []
    const fakePool: PgQueryable = {
      async query(text, values = []) {
        calls.push({ text, values })
        return { rows: [], rowCount: 0 }
      },
    }
    const store = new PostgresStore(fakePool, createPayloadKeyRing(generateMasterKey()))
    const ownerId = '00000000-0000-4000-8000-000000000001'
    const eventId = '00000000-0000-4000-8000-000000000002'
    await store.listEventsForOwner(ownerId, { query: eventId, limit: 50 })
    assert.ok(calls[0].text.includes('owner_id = $1'))
    assert.ok(calls[0].text.includes('id = $2::uuid OR idempotency_key = $3::text'))

    await store.listEventsForOwner(ownerId, { query: 'wh-123', limit: 50 })
    assert.ok(calls[1].text.includes('idempotency_key = $2::text'))

    const updateOutcome = await store.updateEvent(eventId, {
      status: 'delivered',
      expectedLeaseGeneration: 7,
      expectedLeaseOwner: 'worker-a',
      expectedLeaseAtIso: '2026-12-27T00:00:00.000Z',
    })
    assert.equal(updateOutcome, 'not_found')
    assert.ok(calls[2].text.includes('lease_generation = $3'))
    assert.ok(calls[2].text.includes('lease_owner = $4'))
    assert.ok(calls[2].text.includes('lease_expires_at > $5::timestamptz'))
  })

  it('returns fenced when updateEvent misses the lease predicate on an existing row', async () => {
    const fakePool: PgQueryable = {
      async query(text) {
        if (text.startsWith('UPDATE webhook_events')) return { rows: [], rowCount: 0 }
        if (text.startsWith('SELECT 1 FROM webhook_events')) return { rows: [{ '?column?': 1 }], rowCount: 1 }
        return { rows: [], rowCount: 0 }
      },
    }
    const store = new PostgresStore(fakePool, createPayloadKeyRing(generateMasterKey()))
    const outcome = await store.updateEvent('00000000-0000-4000-8000-000000000002', {
      status: 'delivered',
      expectedLeaseGeneration: 1,
      expectedLeaseOwner: 'stale-worker',
      expectedLeaseAtIso: '2026-12-27T00:00:00.000Z',
    })
    assert.equal(outcome, 'fenced')
  })

  it('uses a read-only SELECT for api token heartbeat validation and throttles last_seen/last_used writes', async () => {
    const calls: Array<{ text: string; values: unknown[] }> = []
    const fakePool: PgQueryable = {
      async query(text, values = []) {
        calls.push({ text, values })
        return { rows: [], rowCount: 0 }
      },
    }
    const store = new PostgresStore(fakePool, createPayloadKeyRing(generateMasterKey()))
    await store.findApiToken('tok-hash', '2027-01-01T00:00:00.000Z', { touchLastUsed: false })
    assert.match(calls[0].text, /^SELECT \* FROM api_tokens/)
    assert.doesNotMatch(calls[0].text, /UPDATE api_tokens/)

    await store.findApiToken('tok-hash', '2027-01-01T00:00:00.000Z')
    assert.match(calls[1].text, /WITH touched AS/)
    assert.match(calls[1].text, /last_used_at <= \$2::timestamptz - make_interval\(secs => \$3\)/)

    await store.findSession('sess-hash', '2027-01-01T00:00:00.000Z')
    assert.match(calls[2].text, /WITH touched AS/)
    assert.match(calls[2].text, /last_seen_at <= \$2::timestamptz - make_interval\(secs => \$3\)/)
  })
})
