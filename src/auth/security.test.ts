import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createApp } from '../app.ts'
import { generateMasterKey, sha256Hex } from '../crypto/secrets.ts'
import { createBrevoPasswordResetSender } from '../notify/email.ts'
import { MemoryStore } from '../store/memory.ts'
import { verifySharedSecretHeader } from '../webhook/auth.ts'
import { verifyTurnstileToken } from './turnstile.ts'

describe('shared secret header configuration', () => {
  it('rejects invalid stored header names without throwing', () => {
    assert.deepEqual(verifySharedSecretHeader(new Headers(), 'secret', 'my secret'), {
      ok: false,
      reason: 'invalid_credentials',
    })
  })
})

describe('Cloudflare Turnstile verification', () => {
  it('accepts valid tokens, rejects missing/invalid tokens, and fails closed on network error', async () => {
    assert.equal(
      await verifyTurnstileToken({ siteKey: 'site', secretKey: 'sec' }, ''),
      false,
    )
    assert.equal(
      await verifyTurnstileToken({ siteKey: 'site', secretKey: 'sec' }, 'x'.repeat(2049)),
      false,
    )

    const ok = await verifyTurnstileToken(
      {
        siteKey: 'site',
        secretKey: 'sec',
        fetchImpl: async () => new Response(JSON.stringify({ success: true }), { status: 200 }),
      },
      'valid-token',
      '203.0.113.10',
    )
    assert.equal(ok, true)

    const bad = await verifyTurnstileToken(
      {
        siteKey: 'site',
        secretKey: 'sec',
        fetchImpl: async () => new Response(JSON.stringify({ success: false }), { status: 200 }),
      },
      'bad-token',
    )
    assert.equal(bad, false)

    const failClosed = await verifyTurnstileToken(
      {
        siteKey: 'site',
        secretKey: 'sec',
        fetchImpl: async () => {
          throw new Error('network down')
        },
      },
      'any-token',
    )
    assert.equal(failClosed, false)
  })
})

describe('Brevo password reset email sender', () => {
  it('sends responsive HTML and equivalent plain text when no Brevo template is configured', async () => {
    let payload: Record<string, unknown> = {}
    const send = createBrevoPasswordResetSender({
      apiKey: 'xkeysib-test-key',
      fetchImpl: async (_url, init) => {
        payload = JSON.parse(String(init?.body)) as Record<string, unknown>
        return new Response(null, { status: 201 })
      },
    })
    assert.equal(await send({ toEmail: 'user@example.com', code: '482913', expiresMinutes: 10 }), true)
    assert.match(String(payload.htmlContent), /<table role="presentation"/)
    assert.match(String(payload.htmlContent), /482913/)
    assert.match(String(payload.htmlContent), /10 minutes/)
    assert.match(String(payload.htmlContent), /logo\.png\?email=1/)
    assert.match(String(payload.htmlContent), /tap and hold the code to copy it/i)
    assert.doesNotMatch(String(payload.htmlContent), /<script\b/i)
    assert.match(String(payload.htmlContent), /driftheal-help@outlook.com/)
    assert.match(String(payload.textContent), /Your verification code: 482913/)
    assert.match(String(payload.textContent), /tap and hold the code to copy it/i)
    assert.match(String(payload.textContent), /expires in 10 minutes/)
  })

  it('sends templateId and CODE/EXPIRES_MIN params to Brevo HTTP API', async () => {
    const captured: { url: string; apiKey: string | null; body: Record<string, unknown> } = {
      url: '',
      apiKey: null,
      body: {},
    }

    const send = createBrevoPasswordResetSender({
      apiKey: 'xkeysib-test-key',
      fromEmail: 'drifthealproxy@outlook.com',
      fromName: 'DriftHeal Proxy',
      templateId: 1,
      fetchImpl: async (url, init) => {
        captured.url = String(url)
        captured.apiKey = new Headers(init?.headers).get('api-key')
        captured.body = JSON.parse(String(init?.body)) as Record<string, unknown>
        return new Response(JSON.stringify({ messageId: '<1>' }), { status: 201 })
      },
    })

    const sent = await send({ toEmail: 'user@example.com', code: '482913', expiresMinutes: 10 })
    assert.equal(sent, true)
    assert.equal(captured.url, 'https://api.brevo.com/v3/smtp/email')
    assert.equal(captured.apiKey, 'xkeysib-test-key')
    assert.equal(captured.body.templateId, 1)
    assert.deepEqual(captured.body.params, { CODE: '482913', EXPIRES_MIN: 10 })
    assert.deepEqual(captured.body.sender, {
      name: 'DriftHeal Proxy',
      email: 'drifthealproxy@outlook.com',
    })
  })
})

describe('Confirm password, Turnstile, and password reset flow', () => {
  it('enforces confirmPassword, Turnstile checks, non-enumerating reset codes, and session revocation', async () => {
    const store = new MemoryStore()
    const sentCodes: Array<{ toEmail: string; code: string }> = []
    let nowValue = 1_700_000_000_000

    const app = createApp({
      store,
      masterKey: generateMasterKey(),
      nowMs: () => nowValue,
      turnstile: {
        siteKey: 'public-site-key',
        secretKey: 'private-secret-key',
        fetchImpl: async (_url, init) => {
          const body = String(init?.body ?? '')
          return new Response(
            JSON.stringify({ success: body.includes('response=ok-token') }),
            { status: 200 },
          )
        },
      },
      sendPasswordResetEmail: async (input) => {
        sentCodes.push({ toEmail: input.toEmail, code: input.code })
        return true
      },
      authRateLimitMax: 50,
    })

    const cfg = (await (await app.request('/api/config')).json()) as {
      appVersion: string
      turnstileSiteKey: string | null
      passwordResetEnabled: boolean
    }
    assert.deepEqual(cfg, {
      appVersion: '0.6.0',
      turnstileSiteKey: 'public-site-key',
      passwordResetEnabled: true,
    })

    // Captcha fails closed when missing or invalid
    const badCaptcha = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Alice',
        email: 'alice@example.com',
        password: 'password123',
        confirmPassword: 'password123',
        turnstileToken: 'wrong-token',
      }),
    })
    assert.equal(badCaptcha.status, 403)

    // Mismatched confirm password rejected
    const mismatch = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Alice',
        email: 'alice@example.com',
        password: 'password123',
        confirmPassword: 'password999',
        turnstileToken: 'ok-token',
      }),
    })
    assert.equal(mismatch.status, 400)
    assert.equal(((await mismatch.json()) as { error: string }).error, 'passwords_do_not_match')

    // Valid registration creates session
    const reg = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Alice',
        email: 'alice@example.com',
        password: 'password123',
        confirmPassword: 'password123',
        turnstileToken: 'ok-token',
      }),
    })
    assert.equal(reg.status, 201)
    const cookieMatch = (reg.headers.get('set-cookie') ?? '').match(/dh_session=([^;]+)/)
    assert.ok(cookieMatch)
    const oldCookie = `dh_session=${cookieMatch[1]}`

    // Unknown email returns 200 ok without sending email (anti-enumeration)
    const unknownReset = await app.request('/api/auth/forgot-password', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'missing@example.com', turnstileToken: 'ok-token' }),
    })
    assert.equal(unknownReset.status, 200)
    assert.equal(sentCodes.length, 0)

    // Known email sends 6-digit code
    const knownReset = await app.request('/api/auth/forgot-password', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'alice@example.com', turnstileToken: 'ok-token' }),
    })
    assert.equal(knownReset.status, 200)
    assert.equal(sentCodes.length, 1)
    assert.match(sentCodes[0].code, /^\d{6}$/)

    // Wrong code increments attempts and rejects
    const wrongCode = await app.request('/api/auth/reset-password', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@example.com',
        code: sentCodes[0].code === '000000' ? '111111' : '000000',
        password: 'newpassword123',
        confirmPassword: 'newpassword123',
      }),
    })
    assert.equal(wrongCode.status, 400)

    // Correct code resets password and revokes existing session
    const resetOk = await app.request('/api/auth/reset-password', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@example.com',
        code: sentCodes[0].code,
        password: 'newpassword123',
        confirmPassword: 'newpassword123',
      }),
    })
    assert.equal(resetOk.status, 200)

    // Old session revoked
    const meOld = await app.request('/api/auth/me', { headers: { cookie: oldCookie } })
    assert.equal(meOld.status, 401)

    // Code cannot be reused
    const reuse = await app.request('/api/auth/reset-password', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@example.com',
        code: sentCodes[0].code,
        password: 'anotherpassword1',
        confirmPassword: 'anotherpassword1',
      }),
    })
    assert.equal(reuse.status, 400)

    // Login works with new password and fails with old password
    const loginOld = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@example.com',
        password: 'password123',
        turnstileToken: 'ok-token',
      }),
    })
    assert.equal(loginOld.status, 401)

    nowValue += 1000
    const loginNew = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@example.com',
        password: 'newpassword123',
        turnstileToken: 'ok-token',
      }),
    })
    assert.equal(loginNew.status, 200)

    const user = await store.findUserByEmail('alice@example.com')
    assert.ok(user)
    const audits = await store.listAuditLogs()
    assert.ok(audits.some((a) => a.action === 'password.reset' && a.userRef === sha256Hex(user.id)))

    // CSP permits Cloudflare Turnstile script/frame
    const health = await app.request('/health')
    const cspDirectives = (health.headers.get('content-security-policy') ?? '')
      .split(';')
      .map((directive) => directive.trim().split(/\s+/))
    const allowsCloudflareChallenge = (name: string) =>
      cspDirectives.some(
        ([directive, ...sources]) =>
          directive === name && sources.some((source) => source === 'https://challenges.cloudflare.com'),
      )
    assert.ok(allowsCloudflareChallenge('script-src'))
    assert.ok(allowsCloudflareChallenge('frame-src'))
  })

  it('atomically enforces the 5-attempt cap on parallel password reset requests', async () => {
    const store = new MemoryStore()
    const user = await store.createUser({
      email: 'race-reset@example.com',
      name: 'Race Reset',
      passwordHash: 'salt:hash',
    })
    const nowIso = new Date().toISOString()
    await store.createPasswordResetCode({
      userId: user.id,
      codeHash: sha256Hex(`${user.id}:123456`),
      expiresAtIso: new Date(Date.now() + 600_000).toISOString(),
    })

    const results = await Promise.all(
      Array.from({ length: 10 }, () =>
        store.consumePasswordResetAttempt(
          user.id,
          sha256Hex(`${user.id}:000000`),
          nowIso,
          5,
        ),
      ),
    )
    assert.equal(results.filter((r) => r === 'invalid').length, 5)
    assert.equal(results.filter((r) => r === 'not_found').length, 5)

    // Even with the real code, the exhausted reset code can no longer be used.
    const afterExhaust = await store.consumePasswordResetAttempt(
      user.id,
      sha256Hex(`${user.id}:123456`),
      nowIso,
      5,
    )
    assert.equal(afterExhaust, 'not_found')
  })
})
