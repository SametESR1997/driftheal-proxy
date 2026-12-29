import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { describe, it } from 'node:test'
import Stripe from 'stripe'
import { createApp } from './app.ts'
import { encryptSecret, generateMasterKey, sha256Hex } from './crypto/secrets.ts'
import { normalizeDatabaseUrl } from './db/config.ts'
import { MemoryStore } from './store/memory.ts'
import { verifyShopifyHmac, verifyStripeSignature } from './webhook/auth.ts'

function extractSessionCookie(res: Response): string {
  const raw = res.headers.get('set-cookie') ?? ''
  const match = raw.match(/dh_session=([^;]+)/)
  assert.ok(match, 'expected dh_session cookie')
  return `dh_session=${match[1]}`
}

describe('Hono app integration', () => {
  it('limits password reset code requests and returns a retry delay', async () => {
    const app = createApp({
      store: new MemoryStore(),
      masterKey: generateMasterKey(),
      sendPasswordResetEmail: async () => true,
      nowMs: () => 1_700_000_000_000,
    })
    const requestReset = () => app.request('/api/auth/forgot-password', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'nobody@example.com' }),
    })

    assert.equal((await requestReset()).status, 200)
    assert.equal((await requestReset()).status, 200)
    assert.equal((await requestReset()).status, 200)
    const limited = await requestReset()
    assert.equal(limited.status, 429)
    assert.equal((await limited.json() as { error: string }).error, 'rate_limited')
    assert.equal(limited.headers.get('retry-after'), '900')
  })

  it('supports auth, secret hiding, tenant isolation, drift healing, replay, and GDPR erasure', async () => {
    const store = new MemoryStore()
    const masterKey = generateMasterKey()
    const deliveredPayloads: Array<{ targetUrl: string; body: string; secret?: string }> = []
    const nowValue = 1_700_000_000_000

    const app = createApp({
      store,
      masterKey,
      nowMs: () => nowValue,
      processImmediately: true,
      deliver: async (input) => {
        deliveredPayloads.push({
          targetUrl: input.targetUrl,
          body: new TextDecoder().decode(input.body),
          secret: input.targetSecret,
        })
        return { ok: true, statusCode: 200, errorCode: null, durationMs: 5 }
      },
    })

    const regA = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Alice',
        email: 'alice@example.com',
        password: 'password123',
        confirmPassword: 'password123',
      }),
    })
    assert.equal(regA.status, 201)
    const cookieA = extractSessionCookie(regA)
    assert.ok(!cookieA.includes('alice'))

    const csrfBlocked = await app.request('/api/endpoints', {
      method: 'POST',
      headers: {
        cookie: cookieA,
        origin: 'https://evil.example',
        'content-type': 'application/json',
      },
      body: JSON.stringify({}),
    })
    assert.equal(csrfBlocked.status, 403)

    const createRes = await app.request('/api/endpoints', {
      method: 'POST',
      headers: { cookie: cookieA, 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Orders',
        provider: 'custom',
        targetUrl: 'https://hooks.example.com/orders',
        mode: 'safe',
        targetSecret: 'downstream-secret',
        auth: { type: 'shared_secret', headerName: 'x-webhook-secret', secret: 'source-secret' },
        goldenSchema: {
          type: 'object',
          additionalProperties: false,
          required: ['id', 'totalAmount'],
          properties: {
            id: { type: 'string' },
            totalAmount: { type: 'number' },
          },
        },
      }),
    })
    assert.equal(createRes.status, 201)
    const createdJson = (await createRes.json()) as { endpoint: Record<string, unknown> }
    assert.equal('authConfigEncrypted' in createdJson.endpoint, false)
    assert.ok(!JSON.stringify(createdJson).includes('source-secret'))
    assert.ok(!JSON.stringify(createdJson).includes('downstream-secret'))
    const endpointId = String(createdJson.endpoint.id)
    const mismatchedStandardAuth = await app.request(`/api/endpoints/${endpointId}`, {
      method: 'PATCH',
      headers: { cookie: cookieA, 'content-type': 'application/json' },
      body: JSON.stringify({
        auth: {
          type: 'standard_webhooks',
          algorithm: 'v1',
          currentKey: `whsec_${Buffer.alloc(32, 1).toString('base64')}`,
        },
      }),
    })
    assert.equal(mismatchedStandardAuth.status, 400)
    const standardEndpointResponse = await app.request('/api/endpoints', {
      method: 'POST',
      headers: { cookie: cookieA, 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Standard receiver',
        provider: 'standard_webhooks',
        targetUrl: 'https://hooks.example.com/standard',
        auth: {
          type: 'standard_webhooks',
          algorithm: 'v1',
          currentKey: `whsec_${Buffer.alloc(32, 2).toString('base64')}`,
        },
      }),
    })
    assert.equal(standardEndpointResponse.status, 201, await standardEndpointResponse.clone().text())
    const standardEndpoint = (await standardEndpointResponse.json() as { endpoint: { id: string } }).endpoint
    const mismatchedLegacyAuth = await app.request(`/api/endpoints/${standardEndpoint.id}`, {
      method: 'PATCH',
      headers: { cookie: cookieA, 'content-type': 'application/json' },
      body: JSON.stringify({ auth: { type: 'shared_secret', secret: 'new-secret' } }),
    })
    assert.equal(mismatchedLegacyAuth.status, 400)

    // Tenant isolation: User B cannot read User A's endpoints or events.
    const regB = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Bob',
        email: 'bob@example.com',
        password: 'password123',
        confirmPassword: 'password123',
      }),
    })
    const cookieB = extractSessionCookie(regB)
    const listB = (await (await app.request('/api/endpoints', { headers: { cookie: cookieB } })).json()) as {
      endpoints: unknown[]
    }
    assert.equal(listB.endpoints.length, 0)

    // 1. Valid payload flows straight through without rule healing.
    const validRes = await app.request(`/w/${endpointId}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-webhook-secret': 'source-secret' },
      body: JSON.stringify({ id: 'ord_1', totalAmount: 25 }),
    })
    assert.equal(validRes.status, 202)
    assert.equal(deliveredPayloads.length, 1)
    assert.equal(deliveredPayloads[0].secret, 'downstream-secret')

    // 2. Drifted payload is stored safely, NOT delivered, and generates a proposed rule.
    const driftedRes = await app.request(`/w/${endpointId}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-webhook-secret': 'source-secret' },
      body: JSON.stringify({ id: 'ord_2', total_amount: 99 }),
    })
    assert.equal(driftedRes.status, 202)
    const driftedJson = (await driftedRes.json()) as { eventId: string }
    assert.equal(deliveredPayloads.length, 1)

    const rulesRes = (await (await app.request('/api/rules', { headers: { cookie: cookieA } })).json()) as {
      rules: Array<{ id: string; status: string; jsonataExpression: string }>
    }
    assert.equal(rulesRes.rules.length, 1)
    assert.equal(rulesRes.rules[0].status, 'proposed')

    // User B cannot approve User A's rule.
    const crossApprove = await app.request(`/api/rules/${rulesRes.rules[0].id}/approve`, {
      method: 'POST',
      headers: { cookie: cookieB },
    })
    assert.equal(crossApprove.status, 404)

    // User A approves rule: waiting drifted event is automatically requeued and delivered.
    const approveRes = await app.request(`/api/rules/${rulesRes.rules[0].id}/approve`, {
      method: 'POST',
      headers: { cookie: cookieA },
    })
    assert.equal(approveRes.status, 200)
    const approveJson = (await approveRes.json()) as { requeuedEvents: number }
    assert.equal(approveJson.requeuedEvents, 1)
    assert.equal(deliveredPayloads.length, 2)
    assert.deepEqual(JSON.parse(deliveredPayloads[1].body), { id: 'ord_2', totalAmount: 99 })

    // Manual replay after delivery still succeeds with at-least-once semantics and same event ID.
    const replayRes = await app.request(`/api/events/${driftedJson.eventId}/replay`, {
      method: 'POST',
      headers: { cookie: cookieA },
    })
    assert.equal(replayRes.status, 200)
    assert.equal(deliveredPayloads.length, 3)

    // 3. GDPR erasure removes PII, sessions, raw event payloads, and writes pseudonymized audit log.
    const userA = await store.findUserByEmail('alice@example.com')
    assert.ok(userA)
    const eraseRes = await app.request('/api/privacy/account', {
      method: 'DELETE',
      headers: { cookie: cookieA },
    })
    assert.equal(eraseRes.status, 200)

    const erasedUser = await store.findUserById(userA.id)
    assert.equal(erasedUser?.email, null)
    assert.equal(erasedUser?.name, null)
    assert.ok(erasedUser?.erasedAtIso)

    const storedEvent = await store.findEventById(driftedJson.eventId)
    assert.equal(storedEvent?.status, 'erased')
    assert.equal(storedEvent?.rawBody.byteLength, 0)

    const meAfter = await app.request('/api/auth/me', { headers: { cookie: cookieA } })
    assert.equal(meAfter.status, 401)

    const audits = await store.listAuditLogs()
    assert.ok(audits.some((a) => a.action === 'account.erased' && a.userRef === sha256Hex(userA.id)))
  })

  it('limits fail-open to Golden Schema drift and supports signed cursor plus race-safe batch replay', async () => {
    const store = new MemoryStore()
    const masterKey = generateMasterKey()
    const deliveries: Array<{ body: string; driftContext?: { severity: string; driftId: string } }> = []
    const app = createApp({
      store,
      masterKey,
      nowMs: () => 1_700_000_000_000,
      processImmediately: true,
      deliver: async (input) => {
        deliveries.push({ body: new TextDecoder().decode(input.body), driftContext: input.driftContext })
        return { ok: true, statusCode: 200, errorCode: null, durationMs: 1 }
      },
    })
    const publicConfig = await app.request('/api/config')
    assert.equal((await publicConfig.json() as { appVersion: string }).appVersion, '0.5.4')
    const unauthenticatedToggle = await app.request('/api/settings/fail-open', {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ enabled: false }),
    })
    assert.equal(unauthenticatedToggle.status, 401)
    const registration = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Policy User',
        email: 'policy@example.com',
        password: 'password123',
        confirmPassword: 'password123',
      }),
    })
    const cookie = extractSessionCookie(registration)
    const registeredUser = await store.findUserByEmail('policy@example.com')
    assert.ok(registeredUser)
    const me = await app.request('/api/auth/me', { headers: { cookie } })
    assert.equal(me.status, 200)
    assert.equal(((await me.json()) as { user: { id: string } }).user.id, registeredUser.id)
    const endpointResponse = await app.request('/api/endpoints', {
      method: 'POST',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Policy endpoint',
        provider: 'custom',
        targetUrl: 'https://hooks.example.com/policy',
        mode: 'safe',
        driftPolicy: 'deliver_original',
        auth: { type: 'shared_secret', headerName: 'x-webhook-secret', secret: 'source-secret' },
        goldenSchema: {
          type: 'object',
          additionalProperties: false,
          required: ['id', 'amount'],
          properties: { id: { type: 'string' }, amount: { type: 'number' } },
        },
      }),
    })
    assert.equal(endpointResponse.status, 201)
    const endpointJson = await endpointResponse.json() as { endpoint: { id: string } }
    const endpointId = endpointJson.endpoint.id
    const send = (body: string) => app.request(`/w/${endpointId}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-webhook-secret': 'source-secret' },
      body,
    })

    const first = await send('{"id":"evt_1","amount":"wrong"}')
    assert.equal(first.status, 202)
    assert.equal(deliveries.length, 1)
    assert.equal(deliveries[0].body, '{"id":"evt_1","amount":"wrong"}')
    assert.equal(deliveries[0].driftContext?.severity, 'high')

    const toggleOff = await app.request('/api/settings/fail-open', {
      method: 'PATCH',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ enabled: false }),
    })
    assert.equal(toggleOff.status, 200, await toggleOff.clone().text())
    const second = await send('{"id":"evt_2","amount":"wrong"}')
    assert.equal(second.status, 202)
    assert.equal(deliveries.length, 1)
    const secondJson = await second.json() as { eventId: string }

    const firstPage = await app.request('/api/events?limit=1', { headers: { cookie } })
    const firstPageJson = await firstPage.json() as { events: Array<{ id: string }>; nextCursor: string | null }
    assert.equal(firstPageJson.events.length, 1)
    assert.ok(firstPageJson.nextCursor)
    const secondPage = await app.request(`/api/events?limit=1&cursor=${encodeURIComponent(firstPageJson.nextCursor!)}`, {
      headers: { cookie },
    })
    const secondPageJson = await secondPage.json() as { events: Array<{ id: string }>; nextCursor: string | null }
    assert.equal(secondPageJson.events.length, 1)
    assert.notEqual(firstPageJson.events[0].id, secondPageJson.events[0].id)
    const otherUser = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Other User', email: 'other-policy@example.com',
        password: 'password123', confirmPassword: 'password123',
      }),
    })
    const otherCookie = extractSessionCookie(otherUser)
    const crossTenantCursor = await app.request(
      `/api/events?limit=1&cursor=${encodeURIComponent(firstPageJson.nextCursor!)}`,
      { headers: { cookie: otherCookie } },
    )
    assert.equal(crossTenantCursor.status, 400)

    const dryRun = await app.request('/api/events/replay-batch', {
      method: 'POST',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ eventIds: [secondJson.eventId], dryRun: true }),
    })
    assert.equal(dryRun.status, 200)
    assert.equal((await dryRun.json() as { eligibleCount: number }).eligibleCount, 1)
    const batchRequest = () => app.request('/api/events/replay-batch', {
      method: 'POST',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ eventIds: [secondJson.eventId] }),
    })
    const concurrent = await Promise.all([batchRequest(), batchRequest()])
    const replayCounts = await Promise.all(concurrent.map(async (response) => {
      assert.equal(response.status, 200)
      return (await response.json() as { acceptedCount: number; skippedCount: number })
    }))
    assert.equal(replayCounts.reduce((sum, item) => sum + item.acceptedCount, 0), 1)
    assert.equal(replayCounts.reduce((sum, item) => sum + item.skippedCount, 0), 1)
    assert.ok((await store.listAuditLogs()).some((entry) => entry.action === 'event.replay_batch_queued'))
  })

  it('matches official Stripe SDK constructEvent and Shopify HMAC-SHA256 base64 vectors', () => {
    const stripeSecret = 'whsec_test_parity_secret'
    const timestamp = 1_700_000_000
    const payload = JSON.stringify({ id: 'evt_parity_1', type: 'payment_intent.succeeded' })
    const header = Stripe.webhooks.generateTestHeaderString({
      payload,
      secret: stripeSecret,
      timestamp,
    })

    const sdkEvent = Stripe.webhooks.constructEvent(
      payload,
      header,
      stripeSecret,
      300,
      undefined,
      timestamp,
    )
    assert.equal(sdkEvent.id, 'evt_parity_1')

    const customCheck = verifyStripeSignature(
      new TextEncoder().encode(payload),
      new Headers({ 'stripe-signature': header }),
      stripeSecret,
      timestamp,
      300,
    )
    assert.equal(customCheck.ok, true)

    const shopifySecret = 'shpss_parity_secret'
    const shopifyBody = new TextEncoder().encode('{"id":12345,"email":"buyer@example.com"}')
    const shopifyHmac = createHmac('sha256', shopifySecret).update(shopifyBody).digest('base64')
    assert.equal(
      verifyShopifyHmac(shopifyBody, new Headers({ 'x-shopify-hmac-sha256': shopifyHmac }), shopifySecret).ok,
      true,
    )
  })

  it('enforces authentication request limits and returns 409 on duplicate email race', async () => {
    const store = new MemoryStore()
    const origCreateUser = store.createUser.bind(store)
    store.createUser = async (input) => {
      if (input.email === 'race@example.com') {
        throw new Error('email_already_exists')
      }
      return origCreateUser(input)
    }

    const app = createApp({
      store,
      masterKey: generateMasterKey(),
      authRateLimitMax: 2,
    })

    const raceRes = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Race',
        email: 'race@example.com',
        password: 'password123',
        confirmPassword: 'password123',
      }),
    })
    assert.equal(raceRes.status, 409)

    const secondAuth = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'nobody@example.com', password: 'password123' }),
    })
    assert.equal(secondAuth.status, 401)

    const limitedAuth = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'nobody@example.com', password: 'password123' }),
    })
    assert.equal(limitedAuth.status, 429)
    assert.ok(limitedAuth.headers.get('retry-after'))
  })

  it('does not let invalid webhook auth spend the authenticated endpoint rate limit', async () => {
    const store = new MemoryStore()
    const masterKey = generateMasterKey()
    const owner = await store.createUser({ email: 'hook-limit@example.com', name: 'Hook Limit', passwordHash: 'a:b' })
    const endpoint = await store.createEndpoint({
      ownerId: owner.id,
      name: 'Rate limited endpoint',
      provider: 'custom',
      targetUrl: 'https://hooks.example.com/rate-limit',
      authType: 'shared_secret',
      authConfigEncrypted: encryptSecret(
        JSON.stringify({ type: 'shared_secret', headerName: 'x-webhook-secret', secret: 'valid-secret' }),
        masterKey,
      ),
      targetSecretEncrypted: null,
      mode: 'safe',
      goldenSchema: null,
      retentionDays: 30,
      maxBodyBytes: 1024 * 1024,
    })
    const app = createApp({
      store,
      masterKey,
      trustProxy: true,
      webhookAuthFailureRateLimitMax: 2,
      webhookRateLimitMax: 1,
    })
    const send = (secret: string, sourceIp: string) => app.request(`/w/${endpoint.id}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-webhook-secret': secret,
        'x-forwarded-for': sourceIp,
      },
      body: '{"event":"created"}',
    })

    assert.equal((await send('invalid-secret', '198.51.100.41')).status, 401)
    assert.equal((await send('invalid-secret', '198.51.100.41')).status, 401)
    assert.equal((await send('invalid-secret', '198.51.100.41')).status, 429)
    assert.equal((await send('valid-secret', '198.51.100.41')).status, 202)
    const limited = await send('valid-secret', '198.51.100.42')
    assert.equal(limited.status, 429)
    assert.ok(limited.headers.get('retry-after'))
  })

  it('sets CSP/security headers, bounds password and Telegram body sizes, and upgrades sslmode', async () => {
    const app = createApp({
      store: new MemoryStore(),
      masterKey: generateMasterKey(),
    })

    const health = await app.request('/health')
    assert.equal(health.status, 200)
    assert.ok(health.headers.get('content-security-policy')?.includes("frame-ancestors 'none'"))
    assert.equal(health.headers.get('x-frame-options'), 'DENY')
    assert.equal(health.headers.get('referrer-policy'), 'no-referrer')
    assert.equal(health.headers.get('x-content-type-options'), 'nosniff')
    assert.equal(health.headers.get('cross-origin-resource-policy'), 'same-origin')
    const emailLogo = await app.request('/logo.png?email=1')
    assert.equal(emailLogo.headers.get('cross-origin-resource-policy'), 'cross-origin')

    const longPassword = 'a'.repeat(257)
    const regLong = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Long',
        email: 'long@example.com',
        password: longPassword,
        confirmPassword: longPassword,
      }),
    })
    assert.equal(regLong.status, 400)

    const loginLong = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'long@example.com', password: longPassword }),
    })
    assert.equal(loginLong.status, 401)

    const bigTelegram = await app.request('/webhooks/telegram', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ pad: 'x'.repeat(70 * 1024) }),
    })
    assert.equal(bigTelegram.status, 413)

    assert.equal(
      normalizeDatabaseUrl('postgresql://user:pass@ep.neon.tech/db?sslmode=require&channel_binding=require'),
      'postgresql://user:pass@ep.neon.tech/db?sslmode=verify-full&channel_binding=require',
    )
    assert.equal(
      normalizeDatabaseUrl('postgresql://user:pass@127.0.0.1:5432/driftheal'),
      'postgresql://user:pass@127.0.0.1:5432/driftheal',
    )
  })

  it('reads rightmost X-Forwarded-For hop for rate limiting and decrypts endpoint secrets with previousMasterKeys', async () => {
    const store = new MemoryStore()
    const oldKey = generateMasterKey()
    const newKey = generateMasterKey()
    let deliveredSecret: string | undefined

    const app = createApp({
      store,
      masterKey: newKey,
      previousMasterKeys: [oldKey],
      trustProxy: true,
      trustedProxyHops: 1,
      authRateLimitMax: 2,
      processImmediately: true,
      deliver: async (input) => {
        deliveredSecret = input.targetSecret
        return { ok: true, statusCode: 200, errorCode: null, durationMs: 1 }
      },
    })

    // Spoofed leftmost IP must not bypass rate limits when proxy appends the real client IP on the right.
    const req1 = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '1.1.1.1, 203.0.113.5' },
      body: JSON.stringify({ email: 'x@example.com', password: 'wrong' }),
    })
    const req2 = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '2.2.2.2, 203.0.113.5' },
      body: JSON.stringify({ email: 'x@example.com', password: 'wrong' }),
    })
    const req3 = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '3.3.3.3, 203.0.113.5' },
      body: JSON.stringify({ email: 'x@example.com', password: 'wrong' }),
    })
    assert.equal(req1.status, 401)
    assert.equal(req2.status, 401)
    assert.equal(req3.status, 429)

    // Endpoint encrypted with oldKey still accepts webhooks and delivers targetSecret after master key rotation.
    const user = await store.createUser({ email: 'rot@example.com', name: 'Rot', passwordHash: 'a:b' })
    const ep = await store.createEndpoint({
      ownerId: user.id,
      name: 'Rotated EP',
      provider: 'custom',
      targetUrl: 'https://hooks.example.com/rot',
      authType: 'shared_secret',
      authConfigEncrypted: encryptSecret(
        JSON.stringify({ type: 'shared_secret', headerName: 'x-webhook-secret', secret: 'src-old' }),
        oldKey,
      ),
      targetSecretEncrypted: encryptSecret('dst-old', oldKey),
      mode: 'safe',
      goldenSchema: null,
      retentionDays: 30,
      maxBodyBytes: 1024 * 1024,
    })

    const hook = await app.request(`/w/${ep.id}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-webhook-secret': 'src-old' },
      body: JSON.stringify({ ok: true }),
    })
    assert.equal(hook.status, 202)
    assert.equal(deliveredSecret, 'dst-old')
  })
})
