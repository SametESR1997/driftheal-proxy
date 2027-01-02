import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { describe, it } from 'node:test'
import type { HttpBindings } from '@hono/node-server'
import Stripe from 'stripe'
import { createApp } from './app.ts'
import { decryptSecret, encryptSecret, generateMasterKey, sha256Hex } from './crypto/secrets.ts'
import { normalizeDatabaseUrl } from './db/config.ts'
import { MemoryStore } from './store/memory.ts'
import { verifyShopifyHmac, verifyStripeSignature } from './webhook/auth.ts'
import { totpCodeForTest } from './auth/totp.ts'

function extractSessionCookie(res: Response): string {
  const raw = res.headers.get('set-cookie') ?? ''
  const match = raw.match(/(__Host-dh_session|dh_session_dev|dh_session)=([^;]+)/)
  assert.ok(match, 'expected session cookie')
  return `${match[1]}=${match[2]}`
}

async function registerAndLogin(
  app: ReturnType<typeof createApp>,
  input: { name: string; email: string; password: string; confirmPassword: string; locale?: string },
): Promise<{ registration: Response; login: Response; cookie: string }> {
  const registration = await app.request('/api/auth/register', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ legalAccepted: true, ...input }),
  })
  assert.equal(registration.status, 202)
  const login = await app.request('/api/auth/login', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: input.email, password: input.password }),
  })
  assert.equal(login.status, 200)
  return { registration, login, cookie: extractSessionCookie(login) }
}

async function enableTotpForSession(
  app: ReturnType<typeof createApp>,
  cookie: string,
  password: string,
  nowMs: number,
): Promise<string> {
  const setup = await app.request('/api/auth/mfa/totp/setup', {
    method: 'POST', headers: { cookie, 'content-type': 'application/json' },
    body: JSON.stringify({ currentPassword: password }),
  })
  assert.equal(setup.status, 200, await setup.clone().text())
  const { secret } = await setup.json() as { secret: string }
  const enabled = await app.request('/api/auth/mfa/totp/enable', {
    method: 'POST', headers: { cookie, 'content-type': 'application/json' },
    body: JSON.stringify({ currentPassword: password, code: totpCodeForTest(secret, nowMs) }),
  })
  assert.equal(enabled.status, 200, await enabled.clone().text())
  return secret
}

describe('Hono app integration', () => {
  it('keeps production session cookie name and value below the browser size limit', async () => {
    const app = createApp({
      store: new MemoryStore(),
      masterKey: generateMasterKey(),
      secureCookies: true,
    })
    const { registration, login } = await registerAndLogin(app, {
        name: 'Cookie User',
        email: 'cookie@example.com',
        password: 'Maple-Quartz!47',
        confirmPassword: 'Maple-Quartz!47',
    })
    assert.deepEqual(await registration.json(), { status: 'accepted' })
    const cookieHeader = login.headers.get('set-cookie') ?? ''
    const pair = cookieHeader.split(';', 1)[0] ?? ''
    assert.ok(pair.startsWith('__Host-dh_session='))
    assert.ok(Buffer.byteLength(pair) <= 4096)
    assert.match(cookieHeader, /; Secure(?:;|$)/)
    assert.match(cookieHeader, /; HttpOnly(?:;|$)/)
    assert.match(cookieHeader, /; SameSite=Lax(?:;|$)/)
    assert.match(cookieHeader, /; Path=\/(?:;|$)/)
    assert.doesNotMatch(cookieHeader, /; Domain=/i)
  })

  it('returns an identical registration response for new, existing, and raced email addresses', async () => {
    const store = new MemoryStore()
    const originalCreateUser = store.createUser.bind(store)
    store.createUser = async (input) => {
      if (input.email === 'raced@example.com') throw new Error('email_already_exists')
      return originalCreateUser(input)
    }
    const app = createApp({ store, masterKey: generateMasterKey() })
    await store.createUser({ email: 'existing@example.com', name: 'Existing', passwordHash: 'test-salt:test-hash' })
    const register = (email: string) => app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Candidate',
        email,
        password: 'Maple-Quartz!47',
        confirmPassword: 'Maple-Quartz!47',
        legalAccepted: true,
      }),
    })
    const fresh = await register('fresh@example.com')
    const existing = await register('existing@example.com')
    const raced = await register('raced@example.com')
    assert.equal(fresh.status, 202)
    assert.equal(existing.status, 202)
    assert.equal(raced.status, 202)
    assert.deepEqual(await fresh.json(), { status: 'accepted' })
    assert.deepEqual(await existing.json(), { status: 'accepted' })
    assert.deepEqual(await raced.json(), { status: 'accepted' })
    assert.equal(fresh.headers.has('set-cookie'), false)
    assert.equal(existing.headers.has('set-cookie'), false)
    assert.equal(raced.headers.has('set-cookie'), false)
  })

  it('records rejected authentication and validation requests without logging request content', async () => {
    const lines: string[] = []
    const app = createApp({
      store: new MemoryStore(),
      masterKey: generateMasterKey(),
      logger: {
        debug: (entry) => lines.push(JSON.stringify(entry)),
        info: (entry) => lines.push(JSON.stringify(entry)),
        warn: (entry) => lines.push(JSON.stringify(entry)),
        error: (entry) => lines.push(JSON.stringify(entry)),
      },
    })
    const unauthorized = await app.request('/api/endpoints')
    assert.equal(unauthorized.status, 401)
    const invalid = await app.request('/api/auth/register', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'invalid', password: 'never-log-this-value' }),
    })
    assert.equal(invalid.status, 400)
    assert.ok(lines.some((line) => line.includes('request_rejected') && line.includes('http_401')))
    assert.ok(lines.some((line) => line.includes('request_rejected') && line.includes('http_400')))
    assert.doesNotMatch(lines.join('\n'), /never-log-this-value|invalid@example/)
  })

  it('requires TOTP enrollment, verifies TOTP and single-use recovery codes, and manages sessions', async () => {
    const store = new MemoryStore()
    let nowMs = 1_800_000_000_000
    let sentResetCode = ''
    const app = createApp({
      store,
      masterKey: generateMasterKey(),
      nowMs: () => nowMs,
      requireTotpMfa: true,
      sendPasswordResetEmail: async ({ code }) => { sentResetCode = code; return true },
    })
    const registration = await app.request('/api/auth/register', {
      method: 'POST', headers: { 'content-type': 'application/json', 'user-agent': 'Firefox/120 Android' },
      body: JSON.stringify({ name: 'MFA User', email: 'mfa@example.com', password: 'Maple-Quartz!47', confirmPassword: 'Maple-Quartz!47', legalAccepted: true }),
    })
    assert.equal(registration.status, 202)
    const preEnrollmentLogin = await app.request('/api/auth/login', {
      method: 'POST', headers: { 'content-type': 'application/json', 'user-agent': 'Firefox/120 Android' },
      body: JSON.stringify({ email: 'mfa@example.com', password: 'Maple-Quartz!47' }),
    })
    assert.equal(preEnrollmentLogin.status, 200)
    const preEnrollmentCookie = extractSessionCookie(preEnrollmentLogin)
    const enrollmentLogin = await app.request('/api/auth/login', {
      method: 'POST', headers: { 'content-type': 'application/json', 'user-agent': 'Firefox/120 Android' },
      body: JSON.stringify({ email: 'mfa@example.com', password: 'Maple-Quartz!47' }),
    })
    assert.equal(enrollmentLogin.status, 200)
    const cookie = extractSessionCookie(enrollmentLogin)
    const blocked = await app.request('/api/endpoints', { headers: { cookie } })
    assert.equal(blocked.status, 403)
    assert.deepEqual(await blocked.json(), { error: 'mfa_setup_required' })

    const rejectedSetup = await app.request('/api/auth/mfa/totp/setup', {
      method: 'POST', headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ currentPassword: 'wrong-password' }),
    })
    assert.equal(rejectedSetup.status, 401)
    const setup = await app.request('/api/auth/mfa/totp/setup', {
      method: 'POST', headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ currentPassword: 'Maple-Quartz!47' }),
    })
    assert.equal(setup.status, 200)
    const { secret } = await setup.json() as { secret: string; otpauthUri: string }
    const invalidEnable = await app.request('/api/auth/mfa/totp/enable', {
      method: 'POST', headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ currentPassword: 'Maple-Quartz!47', code: '000000' }),
    })
    assert.equal(invalidEnable.status, 401)
    assert.equal((await invalidEnable.json() as { error: string }).error, 'invalid_mfa_code')

    const enable = await app.request('/api/auth/mfa/totp/enable', {
      method: 'POST', headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ currentPassword: 'Maple-Quartz!47', code: totpCodeForTest(secret, nowMs) }),
    })
    assert.equal(enable.status, 200)
    const recoveryCodes = (await enable.json() as { recoveryCodes: string[] }).recoveryCodes
    assert.equal((await app.request('/api/auth/me', { headers: { cookie: preEnrollmentCookie } })).status, 401)
    assert.equal(recoveryCodes.length, 10)
    assert.equal(new Set(recoveryCodes).size, 10)
    assert.ok(recoveryCodes.every((code) => /^[A-HJ-NP-Z2-9]{8}-[A-HJ-NP-Z2-9]{9}-[A-HJ-NP-Z2-9]{9}$/.test(code)))
    assert.equal((await app.request('/api/endpoints', { headers: { cookie } })).status, 200)

    const mfaRequired = await app.request('/api/auth/login', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'mfa@example.com', password: 'Maple-Quartz!47' }),
    })
    assert.equal(mfaRequired.status, 401)
    assert.equal((await mfaRequired.json() as { error: string }).error, 'mfa_required')

    const replayedTotpLogin = await app.request('/api/auth/login', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'mfa@example.com', password: 'Maple-Quartz!47', mfaCode: totpCodeForTest(secret, nowMs) }),
    })
    assert.equal(replayedTotpLogin.status, 401)
    assert.equal((await replayedTotpLogin.json() as { error: string }).error, 'invalid_mfa_code')
    nowMs += 30_000

    const recoveryLogin = await app.request('/api/auth/login', {
      method: 'POST', headers: { 'content-type': 'application/json', 'user-agent': 'Firefox/120 Android' },
      body: JSON.stringify({ email: 'mfa@example.com', password: 'Maple-Quartz!47', mfaCode: recoveryCodes[0] }),
    })
    assert.equal(recoveryLogin.status, 200)
    const recoveryCookie = extractSessionCookie(recoveryLogin)
    const replayedRecoveryLogin = await app.request('/api/auth/login', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'mfa@example.com', password: 'Maple-Quartz!47', mfaCode: recoveryCodes[0] }),
    })
    assert.equal(replayedRecoveryLogin.status, 401)
    assert.equal((await replayedRecoveryLogin.json() as { error: string }).error, 'invalid_mfa_code')

    const sessionsRes = await app.request('/api/auth/sessions', { headers: { cookie: recoveryCookie } })
    const sessions = (await sessionsRes.json() as { sessions: Array<{ id: string; current: boolean; deviceLabel: string }> }).sessions
    assert.ok(sessions.length >= 2)
    assert.equal(sessions.filter((session) => session.current).length, 1)
    assert.ok(sessions.every((session) => session.deviceLabel === 'Firefox on Android'))
    const current = sessions.find((session) => session.current)!
    const revokeCurrent = await app.request(`/api/auth/sessions/${current.id}`, {
      method: 'DELETE', headers: { cookie: recoveryCookie, 'content-type': 'application/json' },
      body: JSON.stringify({ currentPassword: 'Maple-Quartz!47', mfaCode: recoveryCodes[1] }),
    })
    assert.equal(revokeCurrent.status, 409)
    const revokedOthers = await app.request('/api/auth/sessions/revoke-others', {
      method: 'POST', headers: { cookie: recoveryCookie, 'content-type': 'application/json' },
      body: JSON.stringify({ currentPassword: 'Maple-Quartz!47', mfaCode: recoveryCodes[2] }),
    })
    assert.equal(revokedOthers.status, 200)
    assert.ok(((await revokedOthers.json()) as { revokedCount: number }).revokedCount >= 1)
    const onlyCurrent = await app.request('/api/auth/sessions', { headers: { cookie: recoveryCookie } })
    assert.equal(((await onlyCurrent.json()) as { sessions: unknown[] }).sessions.length, 1)

    const otherSessionLogin = await app.request('/api/auth/login', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'mfa@example.com', password: 'Maple-Quartz!47', mfaCode: recoveryCodes[4] }),
    })
    assert.equal(otherSessionLogin.status, 200)
    const otherSessionCookie = extractSessionCookie(otherSessionLogin)
    nowMs += 30_000
    const rotated = await app.request('/api/auth/mfa/totp/recovery-codes/rotate', {
      method: 'POST', headers: { cookie: recoveryCookie, 'content-type': 'application/json' },
      body: JSON.stringify({ currentPassword: 'Maple-Quartz!47', totpCode: totpCodeForTest(secret, nowMs) }),
    })
    assert.equal(rotated.status, 200)
    const rotatedCodes = (await rotated.json() as { recoveryCodes: string[] }).recoveryCodes
    assert.equal(rotatedCodes.length, 10)
    assert.equal((await app.request('/api/auth/me', { headers: { cookie: otherSessionCookie } })).status, 401)
    const revokedRecoveryCode = await app.request('/api/auth/login', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'mfa@example.com', password: 'Maple-Quartz!47', mfaCode: recoveryCodes[5] }),
    })
    assert.equal(revokedRecoveryCode.status, 401)

    const requestedReset = await app.request('/api/auth/forgot-password', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'mfa@example.com' }),
    })
    assert.equal(requestedReset.status, 200)
    await new Promise((resolve) => setTimeout(resolve, 0))
    assert.match(sentResetCode, /^\d{6}$/)
    const reset = await app.request('/api/auth/reset-password', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'mfa@example.com', code: sentResetCode,
        password: 'Cedar-Quartz!82', confirmPassword: 'Cedar-Quartz!82',
      }),
    })
    assert.equal(reset.status, 200)
    assert.equal((await store.findUserByEmail('mfa@example.com'))?.totpEnabledAtIso === null, false)
    const mfaStillRequired = await app.request('/api/auth/login', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'mfa@example.com', password: 'Cedar-Quartz!82' }),
    })
    assert.equal((await mfaStillRequired.json() as { error: string }).error, 'mfa_required')
    const loginWithRecovery = await app.request('/api/auth/login', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        email: 'mfa@example.com', password: 'Cedar-Quartz!82', mfaCode: rotatedCodes[0],
      }),
    })
    assert.equal(loginWithRecovery.status, 200)
  })

  it('issues one-time scoped API tokens, enforces scopes, and revokes tokens', async () => {
    const store = new MemoryStore()
    let nowMs = 1_800_000_000_000
    const app = createApp({ store, masterKey: generateMasterKey(), nowMs: () => nowMs })
    const { cookie } = await registerAndLogin(app, {
      name: 'CLI user', email: 'cli@example.com', password: 'Maple-Quartz!47', confirmPassword: 'Maple-Quartz!47',
    })
    const tunnel = await app.request('/api/endpoints', {
      method: 'POST',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'CLI tunnel', provider: 'custom', targetKind: 'cli_tunnel',
        auth: { type: 'shared_secret', headerName: 'x-webhook-secret', secret: 'incoming-secret' },
      }),
    })
    assert.equal(tunnel.status, 201)
    const tunnelEndpoint = (await tunnel.json() as { endpoint: { targetKind: string; targetUrl: string } }).endpoint
    assert.equal(tunnelEndpoint.targetKind, 'cli_tunnel')
    assert.equal(tunnelEndpoint.targetUrl, 'tunnel://cli')
    const deniedWithoutStepUp = await app.request('/api/auth/tokens', {
      method: 'POST', headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ scopes: ['endpoints:read'], expiresInDays: 90 }),
    })
    assert.equal(deniedWithoutStepUp.status, 401)
    assert.equal((await deniedWithoutStepUp.json() as { error: string }).error, 'invalid_current_password')
    const deniedWithoutMfa = await app.request('/api/auth/tokens', {
      method: 'POST', headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({
        scopes: ['endpoints:read'], expiresInDays: 90, currentPassword: 'Maple-Quartz!47',
      }),
    })
    assert.equal(deniedWithoutMfa.status, 401)
    assert.equal((await deniedWithoutMfa.json() as { error: string }).error, 'mfa_required')
    const deniedErase = await app.request('/api/privacy/account', {
      method: 'DELETE', headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ currentPassword: 'Maple-Quartz!47' }),
    })
    assert.equal(deniedErase.status, 401)
    assert.equal((await deniedErase.json() as { error: string }).error, 'mfa_required')
    const secret = await enableTotpForSession(app, cookie, 'Maple-Quartz!47', nowMs)
    nowMs += 30_000
    const stepUpCode = totpCodeForTest(secret, nowMs)
    const invalidTokenRequest = await app.request('/api/auth/tokens', {
      method: 'POST', headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ scopes: ['endpoints:read'], expiresInDays: 366,
        currentPassword: 'Maple-Quartz!47', mfaCode: stepUpCode }),
    })
    assert.equal(invalidTokenRequest.status, 400)
    const created = await app.request('/api/auth/tokens', {
      method: 'POST',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({
        scopes: ['endpoints:read', 'events:read'], expiresInDays: 90,
        currentPassword: 'Maple-Quartz!47', mfaCode: stepUpCode,
      }),
    })
    assert.equal(created.status, 201)
    const createdBody = await created.json() as { token: string; apiToken: { id: string; prefix: string } }
    assert.match(createdBody.token, /^dhp_[A-Za-z0-9_-]{40,60}$/)
    assert.equal(createdBody.apiToken.prefix, createdBody.token.slice(0, 12))
    assert.equal(JSON.stringify(await store.listApiTokensByOwner((await store.findUserByEmail('cli@example.com'))!.id)).includes(createdBody.token), false)

    const endpointRead = await app.request('/api/endpoints', { headers: { authorization: `Bearer ${createdBody.token}` } })
    assert.equal(endpointRead.status, 200)
    const endpointWrite = await app.request('/api/endpoints', {
      method: 'POST', headers: { authorization: `Bearer ${createdBody.token}`, 'content-type': 'application/json' }, body: '{}',
    })
    assert.equal(endpointWrite.status, 403)
    assert.deepEqual(await endpointWrite.json(), { error: 'insufficient_scope', requiredScope: 'endpoints:write' })
    const tokenManagement = await app.request('/api/auth/tokens', { headers: { authorization: `Bearer ${createdBody.token}` } })
    assert.equal(tokenManagement.status, 403)

    const listed = await app.request('/api/auth/tokens', { headers: { cookie } })
    assert.equal(listed.status, 200)
    assert.equal(JSON.stringify(await listed.json()).includes('tokenHash'), false)
    const revoked = await app.request(`/api/auth/tokens/${createdBody.apiToken.id}`, { method: 'DELETE', headers: { cookie } })
    assert.equal(revoked.status, 200)
    const afterRevoke = await app.request('/api/endpoints', { headers: { authorization: `Bearer ${createdBody.token}` } })
    assert.equal(afterRevoke.status, 401)
  })

  it('stores account locale preferences and returns them from auth routes', async () => {
    const store = new MemoryStore()
    const app = createApp({ store, masterKey: generateMasterKey() })
    const { cookie } = await registerAndLogin(app, {
      name: 'Locale User',
      email: 'locale@example.com',
      password: 'Maple-Quartz!47',
      confirmPassword: 'Maple-Quartz!47',
      locale: 'de',
    })
    assert.equal((await store.findUserByEmail('locale@example.com'))?.locale, 'de')

    const changed = await app.request('/api/settings/locale', {
      method: 'PATCH',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ locale: 'ja' }),
    })
    assert.equal(changed.status, 200)
    assert.equal(((await changed.json()) as { user: { locale: string } }).user.locale, 'ja')
    assert.equal((await store.findUserByEmail('locale@example.com'))?.locale, 'ja')

    const me = await app.request('/api/auth/me', { headers: { cookie } })
    assert.equal(((await me.json()) as { user: { locale: string } }).user.locale, 'ja')
    const invalid = await app.request('/api/settings/locale', {
      method: 'PATCH',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ locale: 'tr' }),
    })
    assert.equal(invalid.status, 400)
  })

  it('keeps password reset status identical when email delivery fails', async () => {
    const store = new MemoryStore()
    await store.createUser({
      email: 'registered@example.com',
      name: 'Registered',
      passwordHash: 'salt:hash',
    })
    let sendCalls = 0
    let warnings = 0
    const app = createApp({
      store,
      masterKey: generateMasterKey(),
      sendPasswordResetEmail: async () => {
        sendCalls += 1
        return false
      },
      logger: { debug() {}, info() {}, warn() { warnings += 1 }, error() {} },
    })
    const reset = (email: string) => app.request('/api/auth/forgot-password', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email }),
    })

    const registered = await reset('registered@example.com')
    const unknown = await reset('missing@example.com')
    assert.equal(registered.status, 200)
    assert.equal(unknown.status, 200)
    assert.deepEqual(await registered.json(), await unknown.json())
    await new Promise((resolve) => setTimeout(resolve, 0))
    assert.equal(sendCalls, 1)
    assert.equal(warnings, 1)
  })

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

  it('purges expired sessions while keeping live sessions', async () => {
    const store = new MemoryStore()
    const user = await store.createUser({ email: 'sessions@example.com', name: 'Sessions', passwordHash: 'x:y' })
    await store.createSession({
      tokenHash: sha256Hex('expired-session'),
      userId: user.id,
      createdAtIso: '2026-12-28T00:00:00.000Z',
      expiresAtIso: '2026-12-29T00:00:00.000Z',
    })
    await store.createSession({
      tokenHash: sha256Hex('idle-session'),
      userId: user.id,
      createdAtIso: '2026-12-30T00:00:00.000Z',
      expiresAtIso: '2027-01-02T00:00:00.000Z',
    })
    await store.createSession({
      tokenHash: sha256Hex('live-session'),
      userId: user.id,
      createdAtIso: '2026-12-30T00:30:00.000Z',
      expiresAtIso: '2027-01-02T00:00:00.000Z',
    })

    assert.equal(await store.purgeExpiredSessions('2026-12-30T01:01:00.000Z'), 1)
    assert.equal(await store.findSession(sha256Hex('expired-session'), '2026-12-30T01:01:00.000Z'), null)
    assert.equal(await store.findSession(sha256Hex('idle-session'), '2026-12-30T01:01:00.000Z'), null)
    assert.ok(await store.findSession(sha256Hex('live-session'), '2026-12-30T01:01:00.000Z'))
  })

  it('purges only the requesting owner’s expired webhook events', async () => {
    const store = new MemoryStore()
    const nowMs = Date.parse('2027-01-01T00:00:00.000Z')
    const app = createApp({ store, masterKey: generateMasterKey(), nowMs: () => nowMs })
    const ownerA = await registerAndLogin(app, {
      name: 'Purge A', email: 'purge-a@example.com', password: 'Maple-Quartz!47', confirmPassword: 'Maple-Quartz!47',
    })
    await registerAndLogin(app, {
      name: 'Purge B', email: 'purge-b@example.com', password: 'Maple-Quartz!47', confirmPassword: 'Maple-Quartz!47',
    })
    const userA = await store.findUserByEmail('purge-a@example.com')
    const userB = await store.findUserByEmail('purge-b@example.com')
    assert.ok(userA && userB)
    const createEndpoint = (ownerId: string, name: string) => store.createEndpoint({
      ownerId, name, provider: 'custom', targetUrl: 'https://hooks.example.com/purge',
      authType: 'shared_secret', authConfigEncrypted: 'encrypted', targetSecretEncrypted: null,
      mode: 'safe', goldenSchema: null, retentionDays: 1, maxBodyBytes: 1024,
    })
    const endpointA = await createEndpoint(userA.id, 'Purge A')
    const endpointB = await createEndpoint(userB.id, 'Purge B')
    const receivedAtIso = '2026-12-01T00:00:00.000Z'
    const save = (endpointId: string, ownerId: string, idempotencyKey: string) => {
      const rawBody = new TextEncoder().encode('{"event":"expired"}')
      return store.saveEvent({
        endpointId, ownerId, provider: 'custom', idempotencyKey, contentType: 'application/json',
        safeHeaders: {}, rawBody, rawBodySha256: sha256Hex(rawBody), authMethod: 'shared_secret', receivedAtIso,
      })
    }
    const eventA = await save(endpointA.id, userA.id, 'purge-a')
    const eventB = await save(endpointB.id, userB.id, 'purge-b')

    const purged = await app.request('/api/privacy/purge-expired', { method: 'POST', headers: { cookie: ownerA.cookie } })
    assert.deepEqual(await purged.json(), { purgedCount: 1 })
    assert.equal((await store.findEventById(eventA.eventId))?.status, 'erased')
    assert.equal((await store.findEventById(eventB.eventId))?.status, 'accepted')
  })

  it('keeps at most ten active sessions and revokes the oldest on the next login', async () => {
    const store = new MemoryStore()
    const user = await store.createUser({ email: 'session-cap@example.com', name: 'Session Cap', passwordHash: 'x:y' })
    const expiresAtIso = '2027-01-08T00:00:00.000Z'
    for (let index = 0; index < 11; index += 1) {
      await store.createSession({
        tokenHash: sha256Hex(`session-cap-${index}`), userId: user.id,
        createdAtIso: `2027-01-01T00:00:${String(index).padStart(2, '0')}.000Z`, expiresAtIso,
      })
    }
    const sessions = await store.listSessionsByUser(user.id, '2027-01-01T00:01:00.000Z')
    assert.equal(sessions.length, 10)
    assert.equal(await store.findSession(sha256Hex('session-cap-0'), '2027-01-01T00:01:00.000Z'), null)
    assert.ok(await store.findSession(sha256Hex('session-cap-10'), '2027-01-01T00:01:00.000Z'))
  })

  it('supports auth, secret hiding, tenant isolation, drift healing, replay, and GDPR erasure', async () => {
    const store = new MemoryStore()
    const masterKey = generateMasterKey()
    const deliveredPayloads: Array<{ targetUrl: string; body: string; secret?: string }> = []
    let nowValue = 1_700_000_000_000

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

    const { cookie: cookieA } = await registerAndLogin(app, {
      name: 'Alice', email: 'alice@example.com', password: 'Maple-Quartz!47', confirmPassword: 'Maple-Quartz!47',
    })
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
    const updateDestinationSettings = await app.request(`/api/endpoints/${endpointId}`, {
      method: 'PATCH',
      headers: { cookie: cookieA, 'content-type': 'application/json' },
      body: JSON.stringify({ targetSecret: 'rotated-downstream-secret', retentionDays: 90 }),
    })
    assert.equal(updateDestinationSettings.status, 200)
    const updatedEndpoint = await store.findEndpointById(endpointId)
    assert.equal(updatedEndpoint?.retentionDays, 90)
    assert.equal(
      decryptSecret(
        String(updatedEndpoint?.targetSecretEncrypted),
        masterKey,
        { scope: 'endpoint', id: endpointId, ownerId: updatedEndpoint!.ownerId, purpose: 'target_secret' },
      ),
      'rotated-downstream-secret',
    )
    const invalidRetention = await app.request(`/api/endpoints/${endpointId}`, {
      method: 'PATCH', headers: { cookie: cookieA, 'content-type': 'application/json' },
      body: JSON.stringify({ retentionDays: 366 }),
    })
    assert.equal(invalidRetention.status, 400)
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
    const { cookie: cookieB } = await registerAndLogin(app, {
      name: 'Bob', email: 'bob@example.com', password: 'Maple-Quartz!47', confirmPassword: 'Maple-Quartz!47',
    })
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
    assert.equal(deliveredPayloads[0].secret, 'rotated-downstream-secret')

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
      rules: Array<Record<string, unknown> & { id: string; status: string; jsonataExpression: string }>
    }
    assert.equal(rulesRes.rules.length, 1)
    assert.equal(rulesRes.rules[0].status, 'proposed')
    assert.equal('ownerId' in rulesRes.rules[0], false)
    assert.equal('approvedBy' in rulesRes.rules[0], false)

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

    // Already-delivered events cannot be manually replayed via single-event replay.
    const replayRes = await app.request(`/api/events/${driftedJson.eventId}/replay`, {
      method: 'POST',
      headers: { cookie: cookieA },
    })
    assert.equal(replayRes.status, 409)
    assert.equal((await replayRes.json() as { error: string }).error, 'not_replayable')
    assert.equal(deliveredPayloads.length, 2)

    // 3. GDPR erasure removes PII, sessions, raw event payloads, and writes pseudonymized audit log.
    const userA = await store.findUserByEmail('alice@example.com')
    assert.ok(userA)
    const erasureSecret = await enableTotpForSession(app, cookieA, 'Maple-Quartz!47', nowValue)
    nowValue += 30_000
    const eraseRes = await app.request('/api/privacy/account', {
      method: 'DELETE',
      headers: { cookie: cookieA, 'content-type': 'application/json' },
      body: JSON.stringify({ currentPassword: 'Maple-Quartz!47', mfaCode: totpCodeForTest(erasureSecret, nowValue) }),
    })
    assert.equal(eraseRes.status, 200)

    const erasedUser = await store.findUserById(userA.id)
    assert.equal(erasedUser?.email, null)
    assert.equal(erasedUser?.name, null)
    assert.ok(erasedUser?.erasedAtIso)

    const storedEvent = await store.findEventById(driftedJson.eventId)
    assert.equal(storedEvent?.status, 'erased')
    assert.equal(storedEvent?.rawBody.byteLength, 0)
    const erasedEndpoint = await store.findEndpointById(endpointId)
    assert.equal(erasedEndpoint?.name, 'Deleted endpoint')
    assert.equal(erasedEndpoint?.targetUrl, 'https://deleted.invalid/')
    assert.equal(erasedEndpoint?.goldenSchema, null)
    assert.deepEqual(erasedEndpoint?.maskPaths, [])
    assert.equal((await store.listHealingRulesForOwner(userA.id)).length, 0)

    const meAfter = await app.request('/api/auth/me', { headers: { cookie: cookieA } })
    assert.equal(meAfter.status, 401)

    const audits = await store.listAuditLogs()
    assert.ok(audits.some((a) => a.action === 'account.erased' && a.userRef === sha256Hex(userA.id)))
  })

  it('rejects invalid custom header names and enforces the per-account endpoint limit', async () => {
    const store = new MemoryStore()
    const app = createApp({ store, masterKey: generateMasterKey() })
    const { cookie } = await registerAndLogin(app, {
      name: 'Quota User', email: 'quota@example.com', password: 'Maple-Quartz!47', confirmPassword: 'Maple-Quartz!47',
    })
    const invalidHeader = await app.request('/api/endpoints', {
      method: 'POST',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Bad header',
        provider: 'custom',
        targetUrl: 'https://hooks.example.com/bad',
        auth: { type: 'shared_secret', headerName: 'my secret', secret: 'source-secret' },
      }),
    })
    assert.equal(invalidHeader.status, 400)

    const user = await store.findUserByEmail('quota@example.com')
    assert.ok(user)
    const created = []
    for (let index = 0; index < 20; index += 1) {
      created.push(await store.createEndpoint({
        ownerId: user.id,
        name: `Endpoint ${index}`,
        provider: 'custom',
        targetUrl: `https://hooks.example.com/${index}`,
        authType: 'shared_secret',
        authConfigEncrypted: 'encrypted',
        targetSecretEncrypted: null,
        mode: 'safe',
        goldenSchema: null,
        retentionDays: 30,
        maxBodyBytes: 1024 * 1024,
      }))
    }
    const overLimit = await app.request('/api/endpoints', {
      method: 'POST',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Over limit',
        provider: 'custom',
        targetUrl: 'https://hooks.example.com/over-limit',
        auth: { type: 'shared_secret', secret: 'source-secret' },
      }),
    })
    assert.equal(overLimit.status, 429)
    assert.deepEqual(await overLimit.json(), { error: 'endpoint_limit_reached', limit: 20 })

    await store.deleteEndpoint(created[0].id, user.id)
    const afterDelete = await app.request('/api/endpoints', {
      method: 'POST',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Available slot',
        provider: 'custom',
        targetUrl: 'https://hooks.example.com/available',
        auth: { type: 'shared_secret', secret: 'source-secret' },
      }),
    })
    assert.equal(afterDelete.status, 201)
  })

  it('does not allow a rejected healing rule to be approved later through the API', async () => {
    const store = new MemoryStore()
    const app = createApp({ store, masterKey: generateMasterKey() })
    const { cookie } = await registerAndLogin(app, {
      name: 'Rule User', email: 'rule-state@example.com', password: 'Maple-Quartz!47', confirmPassword: 'Maple-Quartz!47',
    })
    const user = await store.findUserByEmail('rule-state@example.com')
    assert.ok(user)
    const endpoint = await store.createEndpoint({
      ownerId: user.id,
      name: 'Rule endpoint',
      provider: 'custom',
      targetUrl: 'https://hooks.example.com/rule',
      authType: 'shared_secret',
      authConfigEncrypted: 'encrypted',
      targetSecretEncrypted: null,
      mode: 'safe',
      goldenSchema: { type: 'object', properties: { id: { type: 'string' } } },
      retentionDays: 30,
      maxBodyBytes: 1024 * 1024,
    })
    const rule = await store.createHealingRule({
      endpointId: endpoint.id,
      ownerId: user.id,
      schemaFingerprint: 'fingerprint',
      jsonataExpression: '{ "id": id }',
      explanation: 'test proposal',
      sampleDiffMasked: [],
      status: 'proposed',
    })
    const reject = await app.request(`/api/rules/${rule.id}/reject`, {
      method: 'POST',
      headers: { cookie },
    })
    assert.equal(reject.status, 200)
    const approve = await app.request(`/api/rules/${rule.id}/approve`, {
      method: 'POST',
      headers: { cookie },
    })
    assert.equal(approve.status, 409)
    assert.equal((await store.findHealingRuleForOwner(rule.id, user.id))?.status, 'rejected')

    const approvedRule = await store.createHealingRule({
      endpointId: endpoint.id, ownerId: user.id, schemaFingerprint: 'fingerprint-approved',
      jsonataExpression: '{ "id": id }', explanation: 'approved rule', sampleDiffMasked: [], status: 'proposed',
    })
    const approveActive = await app.request(`/api/rules/${approvedRule.id}/approve`, {
      method: 'POST', headers: { cookie },
    })
    assert.equal(approveActive.status, 200)
    const revoke = await app.request(`/api/rules/${approvedRule.id}/revoke`, {
      method: 'POST', headers: { cookie },
    })
    assert.equal(revoke.status, 200)
    assert.equal((await store.findHealingRuleForOwner(approvedRule.id, user.id))?.status, 'revoked')
    const revokeAgain = await app.request(`/api/rules/${approvedRule.id}/revoke`, {
      method: 'POST', headers: { cookie },
    })
    assert.equal(revokeAgain.status, 409)
  })

  it('wakes the delivery worker after manual replay failure', async () => {
    const store = new MemoryStore()
    const masterKey = generateMasterKey()
    let kicks = 0
    let throwOnNextDelivery = false
    const app = createApp({
      store,
      masterKey,
      deliver: async () => {
        if (throwOnNextDelivery) {
          throwOnNextDelivery = false
          throw new Error('temporary_delivery_error')
        }
        return { ok: false, statusCode: 503, errorCode: 'http_503', durationMs: 1 }
      },
      onEventAccepted: () => { kicks += 1 },
    })
    const { cookie } = await registerAndLogin(app, {
      name: 'Replay User',
      email: 'replay-wake@example.com',
      password: 'Maple-Quartz!47',
      confirmPassword: 'Maple-Quartz!47',
    })
    const created = await app.request('/api/endpoints', {
      method: 'POST',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Replay endpoint',
        provider: 'custom',
        targetUrl: 'https://hooks.example.com/replay',
        auth: { type: 'shared_secret', headerName: 'x-webhook-secret', secret: 'source-secret' },
      }),
    })
    const endpoint = (await created.json() as { endpoint: { id: string } }).endpoint
    const accepted = await app.request(`/w/${endpoint.id}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-webhook-secret': 'source-secret' },
      body: JSON.stringify({ id: 'evt_replay_wake' }),
    })
    const eventId = (await accepted.json() as { eventId: string }).eventId
    assert.equal(kicks, 1)
    kicks = 0
    await store.updateEvent(eventId, { status: 'dlq', nextAttemptAtIso: null, leaseExpiresAtIso: null, leaseOwner: null })

    const replay = await app.request(`/api/events/${eventId}/replay`, {
      method: 'POST',
      headers: { cookie },
    })
    assert.equal(replay.status, 200)
    assert.equal((await replay.json() as { outcome: string }).outcome, 'retrying')
    assert.equal(kicks, 1)

    const acceptedAfterThrow = await app.request(`/w/${endpoint.id}`, {
      method: 'POST', headers: { 'content-type': 'application/json', 'x-webhook-secret': 'source-secret' },
      body: JSON.stringify({ id: 'evt_replay_wake_throw' }),
    })
    const secondEventId = (await acceptedAfterThrow.json() as { eventId: string }).eventId
    await store.updateEvent(secondEventId, { status: 'dlq', nextAttemptAtIso: null, leaseExpiresAtIso: null, leaseOwner: null })
    kicks = 0
    throwOnNextDelivery = true
    const replayAfterThrow = await app.request(`/api/events/${secondEventId}/replay`, {
      method: 'POST', headers: { cookie },
    })
    assert.equal(replayAfterThrow.status, 200)
    assert.equal((await replayAfterThrow.json() as { outcome: string }).outcome, 'retrying')
    assert.equal(kicks, 1)
    const released = await store.findEventById(secondEventId)
    assert.equal(released?.status, 'retrying')
    assert.equal(released?.leaseOwner, null)
    assert.equal(released?.attemptCount, 1)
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
    assert.equal((await publicConfig.json() as { appVersion: string }).appVersion, '0.7.4')
    const unauthenticatedToggle = await app.request('/api/settings/fail-open', {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ enabled: false }),
    })
    assert.equal(unauthenticatedToggle.status, 401)
    const { cookie } = await registerAndLogin(app, {
      name: 'Policy User', email: 'policy@example.com', password: 'Maple-Quartz!47', confirmPassword: 'Maple-Quartz!47',
    })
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
    const { cookie: otherCookie } = await registerAndLogin(app, {
      name: 'Other User', email: 'other-policy@example.com',
      password: 'Maple-Quartz!47', confirmPassword: 'Maple-Quartz!47',
    })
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

  it('enforces authentication request limits and hides duplicate email races', async () => {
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
        password: 'Maple-Quartz!47',
        confirmPassword: 'Maple-Quartz!47',
        legalAccepted: true,
      }),
    })
    assert.equal(raceRes.status, 202)
    assert.deepEqual(await raceRes.json(), { status: 'accepted' })
    assert.equal(raceRes.headers.has('set-cookie'), false)

    const secondAuth = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'nobody@example.com', password: 'Maple-Quartz!47' }),
    })
    assert.equal(secondAuth.status, 401)

    const limitedAuth = await app.request('/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'nobody@example.com', password: 'Maple-Quartz!47' }),
    })
    assert.equal(limitedAuth.status, 429)
    assert.ok(limitedAuth.headers.get('retry-after'))
  })

  it('uses each direct socket IP for rate limiting when TRUST_PROXY is disabled', async () => {
    const app = createApp({
      store: new MemoryStore(),
      masterKey: generateMasterKey(),
      authRateLimitMax: 1,
    })
    const from = (remoteAddress: string) => {
      const bindings = {
        incoming: { socket: { remoteAddress } },
        outgoing: {},
      } as unknown as HttpBindings
      return app.fetch(new Request('http://localhost/api/auth/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'nobody@example.com', password: 'wrong' }),
      }), bindings)
    }

    assert.equal((await from('192.0.2.10')).status, 401)
    assert.equal((await from('192.0.2.11')).status, 401)
    assert.equal((await from('192.0.2.10')).status, 429)
  })

  it('does not let invalid webhook auth spend the authenticated endpoint rate limit', async () => {
    const store = new MemoryStore()
    const masterKey = generateMasterKey()
    const owner = await store.createUser({ email: 'hook-limit@example.com', name: 'Hook Limit', passwordHash: 'a:b' })
    const endpointId = 'ep-hook-limit'
    const endpoint = await store.createEndpoint({
      id: endpointId,
      ownerId: owner.id,
      name: 'Rate limited endpoint',
      provider: 'custom',
      targetUrl: 'https://hooks.example.com/rate-limit',
      authType: 'shared_secret',
      authConfigEncrypted: encryptSecret(
        JSON.stringify({ type: 'shared_secret', headerName: 'x-webhook-secret', secret: 'valid-secret' }),
        masterKey,
        { scope: 'endpoint', id: endpointId, ownerId: owner.id, purpose: 'auth_config' },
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
    assert.ok(health.headers.get('content-security-policy')?.includes("base-uri 'none'"))
    assert.ok(health.headers.get('content-security-policy')?.includes('report-uri /csp-report'))
    assert.equal(health.headers.get('cross-origin-opener-policy'), 'same-origin')
    assert.equal(health.headers.get('x-frame-options'), 'DENY')
    assert.equal(health.headers.get('referrer-policy'), 'no-referrer')
    assert.equal(health.headers.get('x-content-type-options'), 'nosniff')
    assert.equal(health.headers.get('cross-origin-resource-policy'), 'same-origin')
    const apiConfig = await app.request('/api/config?callback=alert')
    assert.equal(apiConfig.headers.get('cache-control'), 'no-store')
    assert.match(apiConfig.headers.get('content-type') ?? '', /^application\/json/)
    assert.doesNotMatch(await apiConfig.text(), /callback\(/)
    const unsupportedMethod = await app.request('/health', { method: 'PROPFIND' })
    assert.equal(unsupportedMethod.status, 405)
    assert.equal(unsupportedMethod.headers.get('allow'), 'GET, HEAD, POST, PATCH, DELETE, OPTIONS')
    const report = await app.request('/csp-report', {
      method: 'POST',
      headers: { 'content-type': 'application/csp-report' },
      body: JSON.stringify({ 'csp-report': { 'violated-directive': 'script-src', 'document-uri': 'https://example.test/?secret=never-log-this' } }),
    })
    assert.equal(report.status, 204)
    const notFound = await app.request('/unregistered-route')
    assert.equal(notFound.status, 404)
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
        legalAccepted: true,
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
    const epId = 'ep-rotated-1'
    const ep = await store.createEndpoint({
      id: epId,
      ownerId: user.id,
      name: 'Rotated EP',
      provider: 'custom',
      targetUrl: 'https://hooks.example.com/rot',
      authType: 'shared_secret',
      authConfigEncrypted: encryptSecret(
        JSON.stringify({ type: 'shared_secret', headerName: 'x-webhook-secret', secret: 'src-old' }),
        oldKey,
        { scope: 'endpoint', id: epId, ownerId: user.id, purpose: 'auth_config' },
      ),
      targetSecretEncrypted: encryptSecret(
        'dst-old',
        oldKey,
        { scope: 'endpoint', id: epId, ownerId: user.id, purpose: 'target_secret' },
      ),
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

  it('requires legal acceptance uniformly and persists/clears accepted policy metadata', async () => {
    const store = new MemoryStore()
    const nowValue = 1_700_000_000_000
    const app = createApp({ store, masterKey: generateMasterKey(), nowMs: () => nowValue })
    await store.createUser({ email: 'exists@example.com', name: 'Exists', passwordHash: 'a:b' })

    const missingFresh = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'New',
        email: 'new-legal@example.com',
        password: 'Maple-Quartz!47',
        confirmPassword: 'Maple-Quartz!47',
      }),
    })
    const falseExisting = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Existing',
        email: 'exists@example.com',
        password: 'Maple-Quartz!47',
        confirmPassword: 'Maple-Quartz!47',
        legalAccepted: false,
      }),
    })
    assert.equal(missingFresh.status, 400)
    assert.equal(falseExisting.status, 400)
    assert.deepEqual(await missingFresh.json(), { error: 'legal_acceptance_required' })
    assert.deepEqual(await falseExisting.json(), { error: 'legal_acceptance_required' })

    const accepted = await app.request('/api/auth/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Accepted',
        email: 'accepted-legal@example.com',
        password: 'Maple-Quartz!47',
        confirmPassword: 'Maple-Quartz!47',
        legalAccepted: true,
      }),
    })
    assert.equal(accepted.status, 202)
    const user = await store.findUserByEmail('accepted-legal@example.com')
    assert.equal(user?.legalVersion, '2027-01-01')
    assert.equal(user?.legalAcceptedAtIso, new Date(nowValue).toISOString())
  })

  it('enforces webhook auth failure limits with TRUST_PROXY=0 and ignores untrusted X-Real-IP headers', async () => {
    const store = new MemoryStore()
    const masterKey = generateMasterKey()
    const owner = await store.createUser({ email: 'direct-rl@example.com', name: 'Direct RL', passwordHash: 'a:b' })
    const epId = 'ep-direct-rl'
    const ep = await store.createEndpoint({
      id: epId,
      ownerId: owner.id,
      name: 'Direct RL EP',
      provider: 'custom',
      targetUrl: 'https://hooks.example.com/direct-rl',
      authType: 'shared_secret',
      authConfigEncrypted: encryptSecret(
        JSON.stringify({ type: 'shared_secret', headerName: 'x-webhook-secret', secret: 'good' }),
        masterKey,
        { scope: 'endpoint', id: epId, ownerId: owner.id, purpose: 'auth_config' },
      ),
      targetSecretEncrypted: null,
      mode: 'safe',
      goldenSchema: null,
      retentionDays: 30,
      maxBodyBytes: 1024 * 1024,
    })

    const directApp = createApp({
      store,
      masterKey,
      trustProxy: false,
      webhookAuthFailureRateLimitMax: 2,
      authRateLimitMax: 2,
    })
    const sendDirect = (secret: string, remoteAddress: string, spoofHeader: string) => {
      const bindings = {
        incoming: { socket: { remoteAddress } },
        outgoing: {},
      } as unknown as HttpBindings
      return directApp.fetch(new Request(`http://localhost/w/${ep.id}`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-webhook-secret': secret,
          'x-forwarded-for': spoofHeader,
          'x-real-ip': spoofHeader,
        },
        body: '{}',
      }), bindings)
    }

    assert.equal((await sendDirect('bad', '192.0.2.50', '10.0.0.1')).status, 401)
    assert.equal((await sendDirect('bad', '192.0.2.50', '10.0.0.2')).status, 401)
    const blocked = await sendDirect('bad', '192.0.2.50', '10.0.0.3')
    assert.equal(blocked.status, 429)
    assert.ok(blocked.headers.get('retry-after'))

    // Even with trustProxy=true, X-Real-IP is ignored unless trustRealIpHeader=true.
    const proxyApp = createApp({ store: new MemoryStore(), masterKey, trustProxy: true, authRateLimitMax: 1 })
    const sendProxy = (realIp: string) => {
      const bindings = {
        incoming: { socket: { remoteAddress: '198.51.100.1' } },
        outgoing: {},
      } as unknown as HttpBindings
      return proxyApp.fetch(new Request('http://localhost/api/auth/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-real-ip': realIp },
        body: JSON.stringify({ email: 'nobody@example.com', password: 'wrong' }),
      }), bindings)
    }
    assert.equal((await sendProxy('203.0.113.1')).status, 401)
    assert.equal((await sendProxy('203.0.113.2')).status, 429)

    const realIpApp = createApp({
      store: new MemoryStore(),
      masterKey,
      trustProxy: true,
      trustRealIpHeader: true,
      authRateLimitMax: 1,
    })
    const sendTrustedRealIp = (realIp: string) => realIpApp.request('/api/auth/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-real-ip': realIp },
      body: JSON.stringify({ email: 'nobody@example.com', password: 'wrong' }),
    })
    assert.equal((await sendTrustedRealIp('203.0.113.10')).status, 401)
    assert.equal((await sendTrustedRealIp('203.0.113.11')).status, 401)
    assert.equal((await sendTrustedRealIp('203.0.113.10')).status, 429)
  })

  it('rate-limits single replay, rejects erased/delivered events, validates maxBodyBytes/schema bounds, and drops legacy EventStatus', async () => {
    const store = new MemoryStore()
    const masterKey = generateMasterKey()
    const app = createApp({
      store,
      masterKey,
      replayEventsRateLimitMax: 1,
      deliver: async () => ({ ok: true, statusCode: 200, errorCode: null, durationMs: 1 }),
    })
    const { cookie } = await registerAndLogin(app, {
      name: 'Checks',
      email: 'checks@example.com',
      password: 'Maple-Quartz!47',
      confirmPassword: 'Maple-Quartz!47',
    })

    // Legacy EventStatus values rejected
    assert.equal((await app.request('/api/events?status=valid', { headers: { cookie } })).status, 400)
    assert.equal((await app.request('/api/events?status=healed', { headers: { cookie } })).status, 400)

    // maxBodyBytes validation
    const tooBigBody = await app.request('/api/endpoints', {
      method: 'POST',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Too big',
        provider: 'custom',
        targetUrl: 'https://hooks.example.com/big',
        maxBodyBytes: 10 * 1024 * 1024,
        auth: { type: 'shared_secret', headerName: 'x-webhook-secret', secret: 's' },
      }),
    })
    assert.equal(tooBigBody.status, 400)
    assert.equal(((await tooBigBody.json()) as { error: string }).error, 'invalid_max_body_bytes')

    const tooSmallBody = await app.request('/api/endpoints', {
      method: 'POST',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Too small',
        provider: 'custom',
        targetUrl: 'https://hooks.example.com/small',
        maxBodyBytes: 512,
        auth: { type: 'shared_secret', headerName: 'x-webhook-secret', secret: 's' },
      }),
    })
    assert.equal(tooSmallBody.status, 400)

    // Oversized goldenSchema rejected
    const oversizedSchema = await app.request('/api/endpoints', {
      method: 'POST',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Big schema',
        provider: 'custom',
        targetUrl: 'https://hooks.example.com/schema',
        auth: { type: 'shared_secret', headerName: 'x-webhook-secret', secret: 's' },
        goldenSchema: { type: 'object', description: 'x'.repeat(70 * 1024) },
      }),
    })
    assert.equal(oversizedSchema.status, 400)
    assert.equal(((await oversizedSchema.json()) as { error: string }).error, 'schema_too_large')

    // Valid endpoint
    const epRes = await app.request('/api/endpoints', {
      method: 'POST',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'Replay RL',
        provider: 'custom',
        targetUrl: 'https://hooks.example.com/rl',
        maxBodyBytes: 4096,
        auth: { type: 'shared_secret', headerName: 'x-webhook-secret', secret: 's' },
      }),
    })
    assert.equal(epRes.status, 201)
    const ep = ((await epRes.json()) as { endpoint: { id: string; maxBodyBytes: number } }).endpoint
    assert.equal(ep.maxBodyBytes, 4096)

    const patchBadBody = await app.request(`/api/endpoints/${ep.id}`, {
      method: 'PATCH',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ maxBodyBytes: 2 * 1024 * 1024 }),
    })
    assert.equal(patchBadBody.status, 400)

    const ev1 = await app.request(`/w/${ep.id}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-webhook-secret': 's' },
      body: '{"ok":1}',
    })
    const eventId1 = ((await ev1.json()) as { eventId: string }).eventId
    await store.updateEvent(eventId1, { status: 'dlq', nextAttemptAtIso: null, leaseExpiresAtIso: null, leaseOwner: null })

    const firstReplay = await app.request(`/api/events/${eventId1}/replay`, {
      method: 'POST',
      headers: { cookie },
    })
    assert.equal(firstReplay.status, 200)

    // Second single replay in same window hits rate limit.
    const rateLimitedReplay = await app.request(`/api/events/${eventId1}/replay`, {
      method: 'POST',
      headers: { cookie },
    })
    assert.equal(rateLimitedReplay.status, 429)
    assert.ok(rateLimitedReplay.headers.get('retry-after'))

    // Erased event check on fresh rate-limit app
    const app2 = createApp({ store, masterKey, replayEventsRateLimitMax: 10 })
    const { cookie: c2 } = await registerAndLogin(app2, {
      name: 'Erased',
      email: 'erased-check@example.com',
      password: 'Maple-Quartz!47',
      confirmPassword: 'Maple-Quartz!47',
    })
    const ep2Res = await app2.request('/api/endpoints', {
      method: 'POST',
      headers: { cookie: c2, 'content-type': 'application/json' },
      body: JSON.stringify({
        name: 'EP2',
        provider: 'custom',
        targetUrl: 'https://hooks.example.com/ep2',
        auth: { type: 'shared_secret', headerName: 'x-webhook-secret', secret: 's' },
      }),
    })
    const ep2Id = ((await ep2Res.json()) as { endpoint: { id: string } }).endpoint.id
    const ev2 = await app2.request(`/w/${ep2Id}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-webhook-secret': 's' },
      body: '{"ok":2}',
    })
    const eventId2 = ((await ev2.json()) as { eventId: string }).eventId
    await store.updateEvent(eventId2, { status: 'erased', nextAttemptAtIso: null })
    const erasedReplay = await app2.request(`/api/events/${eventId2}/replay`, {
      method: 'POST',
      headers: { cookie: c2 },
    })
    assert.equal(erasedReplay.status, 409)
    assert.equal(((await erasedReplay.json()) as { error: string }).error, 'erased')
  })

  it('rate limits unknown /w/:endpointId requests before looking up the endpoint', async () => {
    const store = new MemoryStore()
    let lookups = 0
    const origFind = store.findEndpointById.bind(store)
    store.findEndpointById = async (id) => {
      lookups += 1
      return origFind(id)
    }
    const app = createApp({
      store,
      masterKey: generateMasterKey(),
      trustProxy: true,
      webhookPreAuthRateLimitMax: 2,
    })
    const send = () => app.request('/w/00000000-0000-4000-8000-000000000999', {
      method: 'POST',
      headers: { 'x-forwarded-for': '198.51.100.77', 'content-type': 'application/json' },
      body: '{}',
    })
    assert.equal((await send()).status, 404)
    assert.equal((await send()).status, 404)
    const blocked = await send()
    assert.equal(blocked.status, 429)
    assert.ok(blocked.headers.get('retry-after'))
    assert.equal(lookups, 2)
  })
})
