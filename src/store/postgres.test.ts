import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createPayloadKeyRing, decryptPayloadBytes } from '../crypto/payload.ts'
import { generateMasterKey } from '../crypto/secrets.ts'
import { PostgresStore, type PgQueryable } from './postgres.ts'

describe('PostgresStore SQL contract', () => {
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

    await store.updateEvent(eventId, {
      status: 'delivered',
      expectedLeaseGeneration: 7,
      expectedLeaseOwner: 'worker-a',
      expectedLeaseAtIso: '2026-12-27T00:00:00.000Z',
    })
    assert.ok(calls[2].text.includes('lease_generation = $3'))
    assert.ok(calls[2].text.includes('lease_owner = $4'))
    assert.ok(calls[2].text.includes('lease_expires_at > $5::timestamptz'))
  })
})
