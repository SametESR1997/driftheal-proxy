import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createApp } from './app.ts'
import { generateMasterKey } from './crypto/secrets.ts'
import { GITHUB_REPO_URL, MAINTENANCE_RETRY_AFTER_SEC } from './maintenance.ts'
import { MemoryStore } from './store/memory.ts'

describe('maintenance mode', () => {
  it('keeps /health at 200 and blocks all web, API, and webhook routes with 503', async () => {
    let storeTouched = false
    const store = new MemoryStore()
    store.findEndpointById = async () => {
      storeTouched = true
      return null
    }

    const app = createApp({
      store,
      masterKey: generateMasterKey(),
      maintenanceMode: true,
      metricsToken: 'tok',
      checkReady: async () => true,
    })

    const health = await app.request('/health')
    assert.equal(health.status, 200)
    assert.deepEqual(await health.json(), { status: 'ok', version: '0.7.4' })

    const root = await app.request('/', { headers: { accept: 'text/html' } })
    assert.equal(root.status, 503)
    assert.equal(root.headers.get('cache-control'), 'no-store')
    assert.equal(root.headers.get('retry-after'), String(MAINTENANCE_RETRY_AFTER_SEC))
    assert.ok((root.headers.get('content-type') ?? '').includes('text/html'))
    const html = await root.text()
    assert.ok(html.includes('Temporarily Unavailable'))
    assert.ok(html.includes(GITHUB_REPO_URL))

    const spaRoute = await app.request('/events/123', { headers: { accept: 'text/html' } })
    assert.equal(spaRoute.status, 503)

    for (const [method, path] of [
      ['GET', '/ready'],
      ['GET', '/metrics'],
      ['GET', '/api/config'],
      ['GET', '/api/endpoints'],
      ['POST', '/w/00000000-0000-4000-8000-000000000001'],
      ['POST', '/webhooks/telegram'],
    ] as const) {
      const res = await app.request(path, {
        method,
        headers: { authorization: 'Bearer tok' },
      })
      assert.equal(res.status, 503, `expected ${method} ${path} to return 503`)
      assert.equal(res.headers.get('cache-control'), 'no-store')
      const body = (await res.json()) as Record<string, unknown>
      assert.equal(body.status, 'maintenance')
      assert.equal(body.moreInfo, GITHUB_REPO_URL)
    }

    assert.equal(storeTouched, false)
  })

  it('supports configurable Retry-After with a 300-second default', async () => {
    assert.equal(MAINTENANCE_RETRY_AFTER_SEC, 300)
    const app = createApp({
      store: new MemoryStore(),
      masterKey: generateMasterKey(),
      maintenanceMode: true,
      maintenanceRetryAfterSec: 120,
    })
    const res = await app.request('/ready')
    assert.equal(res.status, 503)
    assert.equal(res.headers.get('retry-after'), '120')
  })
})
