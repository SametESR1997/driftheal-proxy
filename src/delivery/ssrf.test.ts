import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { encryptSecret, generateMasterKey } from '../crypto/secrets.ts'
import { MemoryStore } from '../store/memory.ts'
import { isBlockedIp, validateTargetUrlSyntax } from './ssrf.ts'
import { computeBackoffMs, processSingleEvent } from './worker.ts'

describe('SSRF protection', () => {
  it('blocks loopback, private, link-local, metadata, and IPv4-mapped addresses', () => {
    for (const ip of [
      '127.0.0.1',
      '10.0.0.5',
      '172.16.0.1',
      '192.168.1.10',
      '169.254.169.254',
      '100.64.0.1',
      '192.0.0.1',
      '198.51.100.1',
      '203.0.113.1',
      '::1',
      '0:0:0:0:0:0:0:1',
      'fc00::1',
      'fe80::1',
      '::ffff:127.0.0.1',
      '::ffff:7f00:1',
      '::ffff:a9fe:a9fe',
      '::7f00:1',
      '64:ff9b::7f00:1',
    ]) {
      assert.equal(isBlockedIp(ip), true, `expected ${ip} to be blocked`)
    }
    assert.equal(isBlockedIp('93.184.216.34'), false)
    assert.equal(isBlockedIp('::ffff:5db8:d822'), false)
    assert.equal(isBlockedIp('2606:2800:220:1:248:1893:25c8:1946'), false)
  })

  it('enforces https and blocks localhost or credentials in target URLs', () => {
    assert.equal(validateTargetUrlSyntax('http://example.com/hook').ok, false)
    assert.equal(validateTargetUrlSyntax('http://example.com/hook', { allowHttpForDev: true }).ok, true)
    assert.equal(validateTargetUrlSyntax('https://localhost/hook').ok, false)
    assert.equal(validateTargetUrlSyntax('https://localhost./hook').ok, false)
    assert.equal(validateTargetUrlSyntax('https://metadata.google.internal/computeMetadata/v1').ok, false)
    assert.equal(validateTargetUrlSyntax('https://metadata.google.internal./computeMetadata/v1').ok, false)
    assert.equal(validateTargetUrlSyntax('https://[::ffff:127.0.0.1]/hook').ok, false)
    assert.equal(validateTargetUrlSyntax('https://[::ffff:169.254.169.254]/latest/meta-data').ok, false)
    assert.equal(validateTargetUrlSyntax('https://user:pass@example.com/hook').ok, false)
    assert.equal(validateTargetUrlSyntax('https://hooks.example.com/in').ok, true)
  })
})

describe('delivery worker retry & DLQ', () => {
  it('retries with exponential backoff and moves to dlq after max attempts', async () => {
    assert.equal(computeBackoffMs(1, 1000), 1000)
    assert.equal(computeBackoffMs(2, 1000), 2000)
    assert.equal(computeBackoffMs(3, 1000), 4000)

    const store = new MemoryStore()
    const masterKey = generateMasterKey()
    const user = await store.createUser({ email: 'a@example.com', name: 'A', passwordHash: 'x:y' })
    const endpoint = await store.createEndpoint({
      ownerId: user.id,
      name: 'EP',
      provider: 'custom',
      targetUrl: 'https://hooks.example.com/receive',
      authType: 'shared_secret',
      authConfigEncrypted: encryptSecret(
        JSON.stringify({ type: 'shared_secret', headerName: 'x-webhook-secret', secret: 's' }),
        masterKey,
      ),
      targetSecretEncrypted: null,
      mode: 'safe',
      goldenSchema: null,
      retentionDays: 30,
      maxBodyBytes: 1024 * 1024,
    })

    const saved = await store.saveEvent({
      endpointId: endpoint.id,
      ownerId: user.id,
      provider: 'custom',
      idempotencyKey: 'k1',
      contentType: 'application/json',
      safeHeaders: {},
      rawBody: new TextEncoder().encode('{"ok":true}'),
      rawBodySha256: 'abc',
      authMethod: 'shared_secret',
      receivedAtIso: new Date(1000).toISOString(),
    })

    const deliverFail = async () => ({ ok: false, statusCode: 503, errorCode: 'http_503', durationMs: 12 })

    const ev1 = (await store.findEventById(saved.eventId))!
    assert.equal(await processSingleEvent(ev1, { store, masterKey, maxAttempts: 2, deliver: deliverFail, nowMs: () => 2000 }), 'retrying')

    const ev2 = (await store.findEventById(saved.eventId))!
    assert.equal(await processSingleEvent(ev2, { store, masterKey, maxAttempts: 2, deliver: deliverFail, nowMs: () => 5000 }), 'dlq')

    const attempts = await store.listDeliveryAttempts(saved.eventId)
    assert.equal(attempts.length, 2)
  })
})
