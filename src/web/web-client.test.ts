import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createApp } from '../app.ts'
import { generateMasterKey } from '../crypto/secrets.ts'
import { MemoryStore } from '../store/memory.ts'
import { validateMaskPaths } from '../webhook/mask.ts'
import { api } from '../../web/src/api.ts'
import { validateMaskPathsInput } from '../../web/src/maskPaths.ts'

describe('web client helpers and API integration', () => {
  it('matches server mask-path validation across valid and invalid inputs', () => {
    const cases: string[][] = [
      [],
      ['/customer/email'],
      ['/users/*/national_id'],
      [''],
      ['customer/email'],
      ['/customer/'],
      ['/customer//email'],
      [`/${'a'.repeat(200)}`],
      [`/${'a'.repeat(199)}`],
      Array.from({ length: 50 }, (_, i) => `/f${i}`),
      Array.from({ length: 51 }, (_, i) => `/f${i}`),
    ]
    for (const candidate of cases) {
      const clientResult = validateMaskPathsInput(candidate)
      const serverResult = validateMaskPaths(candidate)
      assert.equal(
        clientResult === null,
        serverResult.ok,
        `mismatch for ${JSON.stringify(candidate)}: client=${clientResult} server=${JSON.stringify(serverResult)}`,
      )
      if (!serverResult.ok) {
        assert.equal(clientResult, serverResult.reason)
      }
    }
  })

  it('handles register, login, error mapping, and dispatches driftheal:session-expired on 401', async () => {
    const app = createApp({ store: new MemoryStore(), masterKey: generateMasterKey() })
    const origFetch = globalThis.fetch
    const origWindow = (globalThis as { window?: unknown }).window
    let expiredEvents = 0
    let savedCookie = ''

    const fakeWindow = new EventTarget()
    fakeWindow.addEventListener('driftheal:session-expired', () => { expiredEvents += 1 })
    ;(globalThis as { window?: unknown }).window = fakeWindow
    globalThis.fetch = async (input, init) => {
      const url = typeof input === 'string' ? `http://localhost${input}` : String(input)
      const headers = new Headers(init?.headers)
      if (savedCookie) headers.set('cookie', savedCookie)
      const res = await app.request(url, { ...init, headers })
      const setCookie = res.headers.get('set-cookie')
      if (setCookie) {
        const pair = setCookie.split(';', 1)[0]
        if (pair && !setCookie.includes('Max-Age=0')) savedCookie = pair
      }
      return res
    }

    try {
      // Unauthenticated call emits driftheal:session-expired and surfaces API error code.
      await assert.rejects(() => api.me(), /unauthorized/)
      assert.equal(expiredEvents, 1)

      // Registration without legal acceptance fails cleanly.
      await assert.rejects(
        () => api.register({
          name: 'Web User',
          email: 'web@example.com',
          password: 'Maple-Quartz!47',
          confirmPassword: 'Maple-Quartz!47',
          legalAccepted: false,
        }),
        /legal_acceptance_required/,
      )

      // Valid register + login + authenticated /me succeeds without expiring session.
      const reg = await api.register({
        name: 'Web User',
        email: 'web@example.com',
        password: 'Maple-Quartz!47',
        confirmPassword: 'Maple-Quartz!47',
        legalAccepted: true,
      })
      assert.equal(reg.status, 'accepted')

      const loggedIn = await api.login({ email: 'web@example.com', password: 'Maple-Quartz!47' })
      assert.equal(loggedIn.user.email, 'web@example.com')

      const me = await api.me()
      assert.equal(me.user.email, 'web@example.com')
      assert.equal(expiredEvents, 1)

      // Step-up 401 errors (e.g. invalid_current_password, invalid_mfa_code) must NOT expire the session.
      const beforeStepUp = expiredEvents
      globalThis.fetch = async () => new Response(JSON.stringify({ error: 'invalid_current_password' }), {
        status: 401,
        headers: { 'content-type': 'application/json' },
      })
      await assert.rejects(() => api.changePassword({
        currentPassword: 'wrong',
        password: 'Maple-Quartz!48',
        confirmPassword: 'Maple-Quartz!48',
      }), /invalid_current_password/)
      assert.equal(expiredEvents, beforeStepUp)

      // Tunnel endpoint settings omit targetUrl from the PATCH payload when undefined.
      let capturedBody = ''
      globalThis.fetch = async (_input, init) => {
        capturedBody = String(init?.body ?? '')
        return new Response(JSON.stringify({ endpoint: { id: 'ep1' } }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        })
      }
      await api.updateEndpointSettings('ep1', undefined, ['/secret'], 'hold')
      assert.equal(Object.hasOwn(JSON.parse(capturedBody) as Record<string, unknown>, 'targetUrl'), false)

      // Non-JSON 500 error falls back to HTTP status.
      globalThis.fetch = async () => new Response('Internal failure', { status: 500 })
      await assert.rejects(() => api.me(), /HTTP 500/)
    } finally {
      globalThis.fetch = origFetch
      if (origWindow === undefined) delete (globalThis as { window?: unknown }).window
      else (globalThis as { window?: unknown }).window = origWindow
    }
  })
})
