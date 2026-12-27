import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { describe, it } from 'node:test'
import {
  ingestWebhook,
  type EndpointConfig,
  type NewWebhookEvent,
  type WebhookStore,
} from './ingest.ts'
import { maskForLogOrAi } from './mask.ts'

class MemoryWebhookStore implements WebhookStore {
  readonly events: NewWebhookEvent[] = []
  private readonly seenKeys = new Map<string, { eventId: string; rawBodySha256: string }>()
  shouldFail = false

  async saveEvent(event: NewWebhookEvent) {
    if (this.shouldFail) {
      throw new Error('disk full')
    }
    if (event.idempotencyKey) {
      const dedupeKey = `${event.endpointId}:${event.idempotencyKey}`
      const existingId = this.seenKeys.get(dedupeKey)
      if (existingId) {
        return {
          outcome: existingId.rawBodySha256 === event.rawBodySha256 ? 'duplicate' as const : 'conflict' as const,
          eventId: existingId.eventId,
        }
      }
      const eventId = `evt_${this.events.length + 1}`
      this.seenKeys.set(dedupeKey, { eventId, rawBodySha256: event.rawBodySha256 })
      this.events.push(event)
      return { outcome: 'stored' as const, eventId }
    }
    const eventId = `evt_${this.events.length + 1}`
    this.events.push(event)
    return { outcome: 'stored' as const, eventId }
  }
}

const encode = (value: string) => new TextEncoder().encode(value)

describe('ingestWebhook', () => {
  const nowMs = 1_700_000_000_000
  const nowSec = Math.floor(nowMs / 1000)

  it('persists raw bytes and strips sensitive headers for valid shared secret', async () => {
    const store = new MemoryWebhookStore()
    const raw = encode('{\n  "id": "ord_1",\n  "email": "ada@example.com"\n}')
    const endpoint: EndpointConfig = {
      id: 'ep_1',
      ownerId: 'usr_1',
      provider: 'custom',
      active: true,
      auth: { type: 'shared_secret', headerName: 'x-webhook-secret', secret: 'top-secret' },
    }
    const headers = new Headers({
      'Content-Type': 'application/json',
      'X-Webhook-Secret': 'top-secret',
      Authorization: 'Bearer should-not-store',
      Cookie: 'sid=123',
      'X-Request-Id': 'req_9',
    })

    const res = await ingestWebhook({ endpoint, headers, rawBody: raw, store, nowMs })

    assert.equal(res.status, 202)
    assert.deepEqual(res.body, { status: 'accepted', eventId: 'evt_1' })
    assert.equal(store.events.length, 1)
    assert.deepEqual(store.events[0].rawBody, raw)
    assert.equal(store.events[0].idempotencyKey, null)
    assert.deepEqual(store.events[0].safeHeaders, {
      'content-type': 'application/json',
      'x-request-id': 'req_9',
    })
  })

  it('uses payload.id as idempotency key only for Stripe, never dropping non-Stripe updates', async () => {
    const store = new MemoryWebhookStore()
    const customEndpoint: EndpointConfig = {
      id: 'ep_custom',
      ownerId: 'usr_1',
      provider: 'custom',
      active: true,
      auth: { type: 'shared_secret', headerName: 'x-webhook-secret', secret: 's' },
    }
    const headers = new Headers({ 'content-type': 'application/json', 'x-webhook-secret': 's' })

    const created = await ingestWebhook({
      endpoint: customEndpoint,
      headers,
      rawBody: encode('{"id":"order_1","status":"created"}'),
      store,
      nowMs,
    })
    const paid = await ingestWebhook({
      endpoint: customEndpoint,
      headers,
      rawBody: encode('{"id":"order_1","status":"paid"}'),
      store,
      nowMs,
    })
    assert.equal(created.status, 202)
    assert.equal(paid.status, 202)
    assert.equal(store.events.length, 2)

    const stripeSecret = 'whsec_idem'
    const stripeBody = encode('{"id":"evt_unique_1","type":"invoice.paid"}')
    const sig = createHmac('sha256', stripeSecret).update(`${nowSec}.`).update(stripeBody).digest('hex')
    const stripeEndpoint: EndpointConfig = {
      id: 'ep_stripe',
      ownerId: 'usr_1',
      provider: 'stripe',
      active: true,
      auth: { type: 'stripe_signature', secret: stripeSecret },
    }
    const stripeHeaders = new Headers({
      'content-type': 'application/json',
      'stripe-signature': `t=${nowSec},v1=${sig}`,
    })
    const s1 = await ingestWebhook({ endpoint: stripeEndpoint, headers: stripeHeaders, rawBody: stripeBody, store, nowMs })
    const s2 = await ingestWebhook({ endpoint: stripeEndpoint, headers: stripeHeaders, rawBody: stripeBody, store, nowMs })
    assert.equal(s1.status, 202)
    assert.equal(s2.status, 200)
    assert.equal(s2.body.status, 'duplicate')
  })

  it('rejects unauthenticated requests before parsing malformed JSON', async () => {
    const store = new MemoryWebhookStore()
    const endpoint: EndpointConfig = {
      id: 'ep_1',
      ownerId: 'usr_1',
      provider: 'custom',
      active: true,
      auth: { type: 'shared_secret', headerName: 'x-webhook-secret', secret: 'top-secret' },
    }

    const res = await ingestWebhook({
      endpoint,
      headers: new Headers({ 'x-webhook-secret': 'wrong' }),
      rawBody: encode('{not valid json'),
      store,
      nowMs,
    })

    assert.equal(res.status, 401)
    assert.equal(store.events.length, 0)
  })

  it('fails closed with 500 when endpoint secret is missing', async () => {
    const store = new MemoryWebhookStore()
    const endpoint: EndpointConfig = {
      id: 'ep_1',
      ownerId: 'usr_1',
      provider: 'custom',
      active: true,
      auth: { type: 'shared_secret', headerName: 'x-webhook-secret', secret: '' },
    }

    const res = await ingestWebhook({
      endpoint,
      headers: new Headers(),
      rawBody: encode('{"ok":true}'),
      store,
      nowMs,
    })

    assert.equal(res.status, 500)
    assert.equal(store.events.length, 0)
  })

  it('returns 400 for malformed JSON after valid auth', async () => {
    const store = new MemoryWebhookStore()
    const endpoint: EndpointConfig = {
      id: 'ep_1',
      ownerId: 'usr_1',
      provider: 'n8n',
      active: true,
      auth: { type: 'bearer', secret: 'tok_123' },
    }

    const res = await ingestWebhook({
      endpoint,
      headers: new Headers({ authorization: 'Bearer tok_123' }),
      rawBody: encode('{broken'),
      store,
      nowMs,
    })

    assert.equal(res.status, 400)
    assert.equal(store.events.length, 0)
  })

  it('supports basic auth passwords containing colons', async () => {
    const store = new MemoryWebhookStore()
    const endpoint: EndpointConfig = {
      id: 'ep_1',
      ownerId: 'usr_1',
      provider: 'zapier',
      active: true,
      auth: { type: 'basic', username: 'zap', password: 'a:b:c' },
    }
    const token = Buffer.from('zap:a:b:c', 'utf8').toString('base64')

    const res = await ingestWebhook({
      endpoint,
      headers: new Headers({ authorization: `Basic ${token}` }),
      rawBody: encode('{"id":"z1"}'),
      store,
      nowMs,
    })

    assert.equal(res.status, 202)
  })

  it('verifies Shopify base64 HMAC over exact raw bytes', async () => {
    const store = new MemoryWebhookStore()
    const secret = 'shpss_test'
    const raw = encode('{"id": 1,  "topic": "orders/create"}')
    const sig = createHmac('sha256', secret).update(raw).digest('base64')
    const hexSig = createHmac('sha256', secret).update(raw).digest('hex')
    const endpoint: EndpointConfig = {
      id: 'ep_shop',
      ownerId: 'usr_1',
      provider: 'shopify',
      active: true,
      auth: { type: 'shopify_hmac', secret },
    }

    const ok = await ingestWebhook({
      endpoint,
      headers: new Headers({
        'x-shopify-hmac-sha256': sig,
        'x-shopify-webhook-id': 'wh_123',
      }),
      rawBody: raw,
      store,
      nowMs,
    })
    assert.equal(ok.status, 202)
    assert.equal(store.events[0].idempotencyKey, 'wh_123')

    const tampered = await ingestWebhook({
      endpoint,
      headers: new Headers({ 'x-shopify-hmac-sha256': sig }),
      rawBody: encode('{"id":1,"topic":"orders/create"}'),
      store,
      nowMs,
    })
    assert.equal(tampered.status, 401)

    const hexRejected = await ingestWebhook({
      endpoint,
      headers: new Headers({ 'x-shopify-hmac-sha256': hexSig }),
      rawBody: raw,
      store,
      nowMs,
    })
    assert.equal(hexRejected.status, 401)
  })

  it('uses Standard Webhooks webhook-id for endpoint-scoped dedupe and rejects same ID with a different body', async () => {
    const store = new MemoryWebhookStore()
    const secretBytes = Buffer.alloc(32, 9)
    const secret = `whsec_${secretBytes.toString('base64')}`
    const endpoint: EndpointConfig = {
      id: 'ep_standard_a',
      ownerId: 'usr_1',
      provider: 'standard_webhooks',
      active: true,
      auth: { type: 'standard_webhooks', algorithm: 'v1', currentKey: secret },
    }
    const webhookId = 'msg_shared_1'
    const timestamp = String(nowSec)
    const makeHeaders = (body: Uint8Array) => {
      const signed = Buffer.concat([Buffer.from(`${webhookId}.${timestamp}.`), Buffer.from(body)])
      const signature = createHmac('sha256', secretBytes).update(signed).digest('base64')
      return new Headers({
        'content-type': 'application/json',
        'webhook-id': webhookId,
        'webhook-timestamp': timestamp,
        'webhook-signature': `v1,${signature}`,
      })
    }
    const firstBody = encode('{"type":"invoice.paid","amount":1}')
    const changedBody = encode('{"type":"invoice.paid","amount":2}')
    const first = await ingestWebhook({ endpoint, headers: makeHeaders(firstBody), rawBody: firstBody, store, nowMs })
    const duplicate = await ingestWebhook({ endpoint, headers: makeHeaders(firstBody), rawBody: firstBody, store, nowMs })
    const conflict = await ingestWebhook({ endpoint, headers: makeHeaders(changedBody), rawBody: changedBody, store, nowMs })

    assert.equal(first.status, 202)
    assert.equal(store.events[0].idempotencyKey, webhookId)
    assert.equal(duplicate.status, 200)
    assert.equal(conflict.status, 409)

    const otherEndpoint: EndpointConfig = {
      id: 'ep_custom_b',
      ownerId: 'usr_1',
      provider: 'custom',
      active: true,
      auth: { type: 'shared_secret', headerName: 'x-webhook-secret', secret: 'custom-secret' },
    }
    const crossEndpoint = await ingestWebhook({
      endpoint: otherEndpoint,
      headers: new Headers({ 'x-webhook-secret': 'custom-secret', 'x-idempotency-key': webhookId }),
      rawBody: firstBody,
      store,
      nowMs,
    })
    assert.equal(crossEndpoint.status, 202)
  })

  it('verifies Stripe v1 signature, ignores v0, enforces tolerance, and supports rotation', async () => {
    const store = new MemoryWebhookStore()
    const secret = 'whsec_test'
    const raw = encode('{"id":"evt_stripe_1","type":"invoice.paid"}')
    const v1 = createHmac('sha256', secret).update(`${nowSec}.`).update(raw).digest('hex')
    const staleSig = createHmac('sha256', secret)
      .update(`${nowSec - 301}.`)
      .update(raw)
      .digest('hex')
    const endpoint: EndpointConfig = {
      id: 'ep_stripe',
      ownerId: 'usr_1',
      provider: 'stripe',
      active: true,
      auth: { type: 'stripe_signature', secret, toleranceSec: 300 },
    }

    const rotated = await ingestWebhook({
      endpoint,
      headers: new Headers({
        'stripe-signature': `t=${nowSec},v1=deadbeef,v1=${v1},v0=fake`,
      }),
      rawBody: raw,
      store,
      nowMs,
    })
    assert.equal(rotated.status, 202)

    const onlyV0 = await ingestWebhook({
      endpoint,
      headers: new Headers({ 'stripe-signature': `t=${nowSec},v0=${v1}` }),
      rawBody: raw,
      store,
      nowMs,
    })
    assert.equal(onlyV0.status, 401)

    const stale = await ingestWebhook({
      endpoint,
      headers: new Headers({ 'stripe-signature': `t=${nowSec - 301},v1=${staleSig}` }),
      rawBody: raw,
      store,
      nowMs,
    })
    assert.equal(stale.status, 401)
  })

  it('returns 200 duplicate for repeated idempotency key and 503 when storage fails', async () => {
    const store = new MemoryWebhookStore()
    const endpoint: EndpointConfig = {
      id: 'ep_1',
      ownerId: 'usr_1',
      provider: 'custom',
      active: true,
      auth: { type: 'shared_secret', headerName: 'x-webhook-secret', secret: 's' },
    }
    const headers = new Headers({ 'x-webhook-secret': 's', 'x-idempotency-key': 'dup_1' })

    const first = await ingestWebhook({ endpoint, headers, rawBody: encode('{"a":1}'), store, nowMs })
    const second = await ingestWebhook({ endpoint, headers, rawBody: encode('{"a":1}'), store, nowMs })
    assert.equal(first.status, 202)
    assert.equal(second.status, 200)
    assert.equal(store.events.length, 1)

    store.shouldFail = true
    const failed = await ingestWebhook({
      endpoint,
      headers: new Headers({ 'x-webhook-secret': 's', 'x-idempotency-key': 'new_2' }),
      rawBody: encode('{"a":2}'),
      store,
      nowMs,
    })
    assert.equal(failed.status, 503)
  })

  it('returns 413 for oversized payloads without storing', async () => {
    const store = new MemoryWebhookStore()
    const endpoint: EndpointConfig = {
      id: 'ep_1',
      ownerId: 'usr_1',
      provider: 'custom',
      active: true,
      auth: { type: 'shared_secret', headerName: 'x-webhook-secret', secret: 's' },
      maxBodyBytes: 8,
    }

    const res = await ingestWebhook({
      endpoint,
      headers: new Headers({ 'x-webhook-secret': 's' }),
      rawBody: encode('{"too":"large"}'),
      store,
      nowMs,
    })
    assert.equal(res.status, 413)
    assert.equal(store.events.length, 0)
  })

  it('returns 404 for inactive endpoints and matches Make shared secret verbatim', async () => {
    const store = new MemoryWebhookStore()
    const inactive: EndpointConfig = {
      id: 'ep_off',
      ownerId: 'usr_1',
      provider: 'custom',
      active: false,
      auth: { type: 'shared_secret', headerName: 'x-webhook-secret', secret: 's' },
    }
    const offRes = await ingestWebhook({
      endpoint: inactive,
      headers: new Headers({ 'x-webhook-secret': 's' }),
      rawBody: encode('{}'),
      store,
      nowMs,
    })
    assert.equal(offRes.status, 404)

    const makeEndpoint: EndpointConfig = {
      id: 'ep_make',
      ownerId: 'usr_1',
      provider: 'make',
      active: true,
      auth: { type: 'shared_secret', headerName: 'authorization', secret: 'Bearer exact-key' },
    }
    const missingPrefix = await ingestWebhook({
      endpoint: makeEndpoint,
      headers: new Headers({ authorization: 'exact-key' }),
      rawBody: encode('{}'),
      store,
      nowMs,
    })
    assert.equal(missingPrefix.status, 401)
    const exactMatch = await ingestWebhook({
      endpoint: makeEndpoint,
      headers: new Headers({ authorization: 'Bearer exact-key' }),
      rawBody: encode('{}'),
      store,
      nowMs,
    })
    assert.equal(exactMatch.status, 202)
  })
})

describe('maskForLogOrAi', () => {
  it('redacts sensitive keys and inline emails without mutating input', () => {
    const input = {
      orderId: 'ord_1',
      customer: { email: 'ada@example.com', phoneNumber: '555', address: '123 Main' },
      note: 'Contact bob@example.org for delivery',
      apiKey: 'secret',
    }

    const masked = maskForLogOrAi(input)

    assert.deepEqual(masked, {
      orderId: 'ord_1',
      customer: { email: '[REDACTED]', phoneNumber: '[REDACTED]', address: '[REDACTED]' },
      note: 'Contact [REDACTED_EMAIL] for delivery',
      apiKey: '[REDACTED]',
    })
    assert.equal(input.customer.email, 'ada@example.com')
  })
})
