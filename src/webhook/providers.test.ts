import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { describe, it } from 'node:test'
import Stripe from 'stripe'
import { createApp } from '../app.ts'
import { generateMasterKey } from '../crypto/secrets.ts'
import { MemoryStore } from '../store/memory.ts'

function extractCookie(res: Response): string {
  const match = (res.headers.get('set-cookie') ?? '').match(/(__Host-dh_session|dh_session_dev|dh_session)=([^;]+)/)
  assert.ok(match)
  return `${match[1]}=${match[2]}`
}

describe('Provider end-to-end flows & endpoint deletion', () => {
  it('accepts verified Stripe, Shopify, n8n, Make, and Zapier payloads and isolates endpoint deletion', async () => {
    const store = new MemoryStore()
    const masterKey = generateMasterKey()
    const delivered: string[] = []
    const nowValue = 1_700_000_000_000
    const nowSec = Math.floor(nowValue / 1000)

    const app = createApp({
      store,
      masterKey,
      nowMs: () => nowValue,
      processImmediately: true,
      deliver: async (input) => {
        delivered.push(input.eventId)
        return { ok: true, statusCode: 200, errorCode: null, durationMs: 3 }
      },
    })

    const regA = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'A',
        email: 'prov-a@example.com',
        password: 'Maple-Quartz!47',
        confirmPassword: 'Maple-Quartz!47',
        legalAccepted: true,
      }),
    })
    assert.equal(regA.status, 202)
    const loginA = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'prov-a@example.com', password: 'Maple-Quartz!47' }),
    })
    assert.equal(loginA.status, 200)
    const cookieA = extractCookie(loginA)

    const regB = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'B',
        email: 'prov-b@example.com',
        password: 'Maple-Quartz!47',
        confirmPassword: 'Maple-Quartz!47',
        legalAccepted: true,
      }),
    })
    assert.equal(regB.status, 202)
    const loginB = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'prov-b@example.com', password: 'Maple-Quartz!47' }),
    })
    assert.equal(loginB.status, 200)
    const cookieB = extractCookie(loginB)

    const createEp = async (body: Record<string, unknown>) => {
      const res = await app.request('/api/endpoints', {
        method: 'POST',
        headers: { cookie: cookieA, 'content-type': 'application/json' },
        body: JSON.stringify({ targetUrl: 'https://hooks.example.com/dest', mode: 'safe', ...body }),
      })
      assert.equal(res.status, 201)
      return ((await res.json()) as { endpoint: { id: string } }).endpoint.id
    }

    const stripeEp = await createEp({
      name: 'Stripe',
      provider: 'stripe',
      auth: { type: 'stripe_signature', secret: 'whsec_prov' },
    })
    const stripeBody = JSON.stringify({ id: 'evt_st_1', type: 'payment_intent.succeeded' })
    const stripeSig = Stripe.webhooks.generateTestHeaderString({
      payload: stripeBody,
      secret: 'whsec_prov',
      timestamp: nowSec,
    })
    assert.equal(
      (
        await app.request(`/w/${stripeEp}`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'stripe-signature': stripeSig },
          body: stripeBody,
        })
      ).status,
      202,
    )

    const shopifyEp = await createEp({
      name: 'Shopify',
      provider: 'shopify',
      auth: { type: 'shopify_hmac', secret: 'shpss_prov' },
    })
    const shopifyBody = '{"id":101,"topic":"orders/create"}'
    const shopifySig = createHmac('sha256', 'shpss_prov').update(shopifyBody).digest('base64')
    assert.equal(
      (
        await app.request(`/w/${shopifyEp}`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'x-shopify-hmac-sha256': shopifySig,
            'x-shopify-webhook-id': 'sh_wh_1',
          },
          body: shopifyBody,
        })
      ).status,
      202,
    )

    const n8nEp = await createEp({
      name: 'n8n',
      provider: 'n8n',
      auth: { type: 'bearer', secret: 'n8n-tok' },
    })
    assert.equal(
      (
        await app.request(`/w/${n8nEp}`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', authorization: 'Bearer n8n-tok' },
          body: '{"id":"n8n_1"}',
        })
      ).status,
      202,
    )

    const makeEp = await createEp({
      name: 'Make',
      provider: 'make',
      auth: { type: 'shared_secret', headerName: 'authorization', secret: 'Bearer make-exact' },
    })
    assert.equal(
      (
        await app.request(`/w/${makeEp}`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', authorization: 'Bearer make-exact' },
          body: '{"id":"mk_1"}',
        })
      ).status,
      202,
    )

    const zapEp = await createEp({
      name: 'Zapier',
      provider: 'zapier',
      auth: { type: 'basic', username: 'zap', password: 'pw:with:colons' },
    })
    const basic = Buffer.from('zap:pw:with:colons', 'utf8').toString('base64')
    assert.equal(
      (
        await app.request(`/w/${zapEp}`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', authorization: `Basic ${basic}` },
          body: '{"id":"zp_1"}',
        })
      ).status,
      202,
    )

    assert.equal(delivered.length, 5)

    // Tenant B cannot delete Tenant A's endpoint.
    assert.equal(
      (await app.request(`/api/endpoints/${zapEp}`, { method: 'DELETE', headers: { cookie: cookieB } }))
        .status,
      404,
    )
    assert.equal(
      (await app.request(`/api/endpoints/${zapEp}`, { method: 'DELETE', headers: { cookie: cookieA } }))
        .status,
      200,
    )
    assert.equal(await store.findEndpointById(zapEp), null)
  })
})
