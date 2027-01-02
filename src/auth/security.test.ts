import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createApp } from '../app.ts'
import { BREACHED_PASSWORD_BLOCKLIST_VERSION, COMMON_PASSWORD_BLOCKLIST_SIZE, isCommonPassword } from './password-policy.ts'
import { BREACHED_PASSWORD_LIST_ENTRIES } from './breached-passwords.ts'
import { generateMasterKey, sha256Hex } from '../crypto/secrets.ts'
import { createBrevoPasswordResetSender } from '../notify/email.ts'
import { MemoryStore } from '../store/memory.ts'
import { verifySharedSecretHeader } from '../webhook/auth.ts'
import { verifyTurnstileToken } from './turnstile.ts'

function extractSessionCookie(response: Response): string {
  const match = (response.headers.get('set-cookie') ?? '')
    .match(/(__Host-dh_session|dh_session_dev|dh_session)=([^;]+)/)
  assert.ok(match, 'expected a session cookie')
  return `${match[1]}=${match[2]}`
}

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
    assert.doesNotMatch(String(payload.htmlContent), /logo\.png\?email=1/)
    assert.match(String(payload.htmlContent), /tap and hold the code to copy it/i)
    assert.doesNotMatch(String(payload.htmlContent), /<script\b/i)
    assert.match(String(payload.htmlContent), /Contact your DriftHeal service operator for help\./)
    assert.doesNotMatch(String(payload.textContent), /driftheal-help@outlook\.com|driftheal-proxy\.onrender\.com/)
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
      publicBaseUrl: 'https://tenant.example',
      supportEmail: 'help@tenant.example',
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
    assert.deepEqual(captured.body.params, {
      CODE: '482913', EXPIRES_MIN: 10,
      SUPPORT_EMAIL: 'help@tenant.example', PUBLIC_BASE_URL: 'https://tenant.example',
    })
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
    const authLogs: string[] = []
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
      supportEmail: 'helpdesk@example.com',
      sendPasswordResetEmail: async (input) => {
        sentCodes.push({ toEmail: input.toEmail, code: input.code })
        return true
      },
      authRateLimitMax: 50,
      logger: {
        debug: (entry) => authLogs.push(JSON.stringify(entry)),
        info: (entry) => authLogs.push(JSON.stringify(entry)),
        warn: (entry) => authLogs.push(JSON.stringify(entry)),
        error: (entry) => authLogs.push(JSON.stringify(entry)),
      },
    })

    const cfg = (await (await app.request('/api/config')).json()) as {
      appVersion: string
      turnstileSiteKey: string | null
      passwordResetEnabled: boolean
      supportEmail: string | null
    }
    assert.deepEqual(cfg, {
      appVersion: '0.7.3',
      legalVersion: '2027-01-01',
      turnstileSiteKey: 'public-site-key',
      passwordResetEnabled: true,
      supportEmail: 'helpdesk@example.com',
    })

    // Captcha fails closed when missing or invalid
    const badCaptcha = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Alice',
        email: 'alice@example.com',
        password: 'Maple-Quartz!47',
        confirmPassword: 'Maple-Quartz!47',
        legalAccepted: true,
        turnstileToken: 'wrong-token',
      }),
    })
    assert.equal(badCaptcha.status, 403)

    const commonPassword = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Alice',
        email: 'alice@example.com',
        password: 'password123',
        confirmPassword: 'password123',
        legalAccepted: true,
        turnstileToken: 'ok-token',
      }),
    })
    assert.equal(commonPassword.status, 400)
    assert.equal(((await commonPassword.json()) as { error: string }).error, 'common_password')

    // Mismatched confirm password rejected
    const mismatch = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Alice',
        email: 'alice@example.com',
        password: 'Maple-Quartz!47',
        confirmPassword: 'password999',
        legalAccepted: true,
        turnstileToken: 'ok-token',
      }),
    })
    assert.equal(mismatch.status, 400)
    assert.equal(((await mismatch.json()) as { error: string }).error, 'passwords_do_not_match')

    // Valid registration is accepted, and login creates the session.
    const reg = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Alice',
        email: 'alice@example.com',
        password: 'Maple-Quartz!47',
        confirmPassword: 'Maple-Quartz!47',
        legalAccepted: true,
        turnstileToken: 'ok-token',
      }),
    })
    assert.equal(reg.status, 202)
    assert.deepEqual(await reg.json(), { status: 'accepted' })
    const initialLogin = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'alice@example.com', password: 'Maple-Quartz!47', turnstileToken: 'ok-token' }),
    })
    assert.equal(initialLogin.status, 200)
    const oldCookie = extractSessionCookie(initialLogin)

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

    const commonResetPassword = await app.request('/api/auth/reset-password', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@example.com',
        code: sentCodes[0].code,
        password: 'password123',
        confirmPassword: 'password123',
      }),
    })
    assert.equal(commonResetPassword.status, 400)
    assert.equal(((await commonResetPassword.json()) as { error: string }).error, 'common_password')

    // Wrong code increments attempts and rejects
    const wrongCode = await app.request('/api/auth/reset-password', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@example.com',
        code: sentCodes[0].code === '000000' ? '111111' : '000000',
        password: 'newMaple-Quartz!47',
        confirmPassword: 'newMaple-Quartz!47',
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
        password: 'newMaple-Quartz!47',
        confirmPassword: 'newMaple-Quartz!47',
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
        password: 'Birch-Lantern!64',
        confirmPassword: 'Birch-Lantern!64',
      }),
    })
    assert.equal(reuse.status, 400)

    // Login works with new password and fails with old password
    const loginOld = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'alice@example.com',
        password: 'Maple-Quartz!47',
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
        password: 'newMaple-Quartz!47',
        turnstileToken: 'ok-token',
      }),
    })
    assert.equal(loginNew.status, 200)
    const currentCookie = extractSessionCookie(loginNew)

    const otherLogin = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'alice@example.com', password: 'newMaple-Quartz!47', turnstileToken: 'ok-token' }),
    })
    assert.equal(otherLogin.status, 200)
    const otherCookie = extractSessionCookie(otherLogin)

    const weakChange = await app.request('/api/auth/change-password', {
      method: 'POST',
      headers: { cookie: currentCookie, 'content-type': 'application/json' },
      body: JSON.stringify({ currentPassword: 'newMaple-Quartz!47', password: 'password123', confirmPassword: 'password123' }),
    })
    assert.equal(weakChange.status, 400)
    assert.equal(((await weakChange.json()) as { error: string }).error, 'common_password')

    const mismatchChange = await app.request('/api/auth/change-password', {
      method: 'POST',
      headers: { cookie: currentCookie, 'content-type': 'application/json' },
      body: JSON.stringify({ currentPassword: 'newMaple-Quartz!47', password: 'River-Cloud!52', confirmPassword: 'Different-Cloud!52' }),
    })
    assert.equal(mismatchChange.status, 400)
    assert.equal(((await mismatchChange.json()) as { error: string }).error, 'passwords_do_not_match')

    const badCurrentPassword = await app.request('/api/auth/change-password', {
      method: 'POST',
      headers: { cookie: currentCookie, 'content-type': 'application/json' },
      body: JSON.stringify({ currentPassword: 'wrong-current-password', password: 'River-Cloud!52', confirmPassword: 'River-Cloud!52' }),
    })
    assert.equal(badCurrentPassword.status, 401)
    assert.equal(((await badCurrentPassword.json()) as { error: string }).error, 'invalid_current_password')

    const changePassword = await app.request('/api/auth/change-password', {
      method: 'POST',
      headers: { cookie: currentCookie, 'content-type': 'application/json' },
      body: JSON.stringify({ currentPassword: 'newMaple-Quartz!47', password: 'River-Cloud!52', confirmPassword: 'River-Cloud!52' }),
    })
    assert.equal(changePassword.status, 200)
    const rotatedCookie = extractSessionCookie(changePassword)
    assert.equal((await app.request('/api/auth/me', { headers: { cookie: rotatedCookie } })).status, 200)
    assert.equal((await app.request('/api/auth/me', { headers: { cookie: currentCookie } })).status, 401)
    assert.equal((await app.request('/api/auth/me', { headers: { cookie: otherCookie } })).status, 401)
    assert.equal(changePassword.headers.get('cache-control'), 'no-store')

    const user = await store.findUserByEmail('alice@example.com')
    assert.ok(user)
    const audits = await store.listAuditLogs()
    assert.ok(audits.some((a) => a.action === 'password.reset' && a.userRef === sha256Hex(user.id)))
    assert.ok(audits.some((a) => a.action === 'password.changed' && a.userRef === sha256Hex(user.id)))
    const loginLogs = authLogs.map((line) => JSON.parse(line) as Record<string, unknown>)
      .filter((entry) => entry.operation === 'login')
    assert.ok(loginLogs.some((entry) => entry.outcome === 'failure' && typeof entry.requestId === 'string'))
    assert.ok(loginLogs.some((entry) => entry.outcome === 'success' && typeof entry.requestId === 'string'))
    assert.doesNotMatch(JSON.stringify(loginLogs), /alice@example\.com|Maple-Quartz|newMaple|River-Cloud|wrong-current-password/)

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

  it('rotates the same browser session when login succeeds and clears legacy cookies', async () => {
    const store = new MemoryStore()
    const app = createApp({ store, masterKey: generateMasterKey() })
    const registration = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'Session User', email: 'session@example.com', password: 'Maple-Quartz!47', confirmPassword: 'Maple-Quartz!47', legalAccepted: true }),
    })
    assert.equal(registration.status, 202)
    const initialLogin = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'session@example.com', password: 'Maple-Quartz!47' }),
    })
    assert.equal(initialLogin.status, 200)
    const firstCookie = extractSessionCookie(initialLogin)
    const login = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { cookie: firstCookie, 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'session@example.com', password: 'Maple-Quartz!47' }),
    })
    assert.equal(login.status, 200)
    const secondCookie = extractSessionCookie(login)
    assert.notEqual(firstCookie, secondCookie)
    assert.equal((await app.request('/api/auth/me', { headers: { cookie: firstCookie } })).status, 401)
    assert.equal((await app.request('/api/auth/me', { headers: { cookie: secondCookie } })).status, 200)

    const legacy = await app.request('/api/auth/me', { headers: { cookie: `dh_session=${firstCookie.split('=')[1]}` } })
    assert.equal(legacy.status, 401)
    assert.match(legacy.headers.get('set-cookie') ?? '', /dh_session=;.*Max-Age=0/i)
  })

  it('uses production-only HSTS and the __Host- cookie contract', async () => {
    const store = new MemoryStore()
    const app = createApp({ store, masterKey: generateMasterKey(), secureCookies: true })
    const response = await app.request('https://driftheal.example/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'Secure User', email: 'secure@example.com', password: 'Maple-Quartz!47', confirmPassword: 'Maple-Quartz!47', legalAccepted: true }),
    })
    assert.equal(response.status, 202)
    const login = await app.request('https://driftheal.example/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'secure@example.com', password: 'Maple-Quartz!47' }),
    })
    assert.equal(login.status, 200)
    const sessionHeaders = login.headers.get('set-cookie') ?? ''
    assert.match(sessionHeaders, /__Host-dh_session=[^;,]+/)
    assert.match(sessionHeaders, /HttpOnly/i)
    assert.match(sessionHeaders, /Secure/i)
    assert.match(sessionHeaders, /SameSite=Lax/i)
    assert.match(sessionHeaders, /Path=\//i)
    assert.doesNotMatch(sessionHeaders, /Domain=/i)
    assert.match(response.headers.get('strict-transport-security') ?? '', /max-age=31536000/i)
    assert.doesNotMatch(response.headers.get('strict-transport-security') ?? '', /preload/i)
    assert.equal(response.headers.get('cache-control'), 'no-store')

    const localApp = createApp({ store: new MemoryStore(), masterKey: generateMasterKey() })
    const local = await localApp.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'Dev User', email: 'dev@example.com', password: 'Maple-Quartz!47', confirmPassword: 'Maple-Quartz!47', legalAccepted: true }),
    })
    assert.equal(local.status, 202)
    const localLogin = await localApp.request('/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'dev@example.com', password: 'Maple-Quartz!47' }),
    })
    assert.match(localLogin.headers.get('set-cookie') ?? '', /dh_session_dev=/)
    assert.equal(local.headers.get('strict-transport-security'), null)
  })

  it('keeps a versioned local common-password list with at least 3,000 entries', () => {
    assert.ok(COMMON_PASSWORD_BLOCKLIST_SIZE >= 3_000)
    assert.ok(BREACHED_PASSWORD_LIST_ENTRIES.length >= 3_000)
    assert.match(BREACHED_PASSWORD_BLOCKLIST_VERSION, /SecLists xato-net top-100000/)
    assert.equal(isCommonPassword('Password123'), true)
    assert.equal(isCommonPassword('DRIFTHEALPROXY'), true)
    assert.equal(isCommonPassword(BREACHED_PASSWORD_LIST_ENTRIES[4999].toUpperCase()), true)
    assert.equal(isCommonPassword('Maple-Quartz!47'), false)
  })

  it('accepts a 64-character password without truncating or normalizing it', async () => {
    const store = new MemoryStore()
    const app = createApp({ store, masterKey: generateMasterKey() })
    const password = 'Z'.repeat(64)
    const registration = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Long Password', email: 'long-password@example.com', password,
        confirmPassword: password, legalAccepted: true,
      }),
    })
    assert.equal(registration.status, 202)
    const user = await store.findUserByEmail('long-password@example.com')
    assert.ok(user?.passwordHash)
    const login = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'long-password@example.com', password }),
    })
    assert.equal(login.status, 200)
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
