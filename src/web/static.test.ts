import assert from 'node:assert/strict'
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { Hono } from 'hono'
import { registerStaticRoutes } from './static.ts'

describe('static web routes', () => {
  it('serves built assets, allows HTML SPA navigations, and never maps missing files or API paths to index.html', async () => {
    const root = await mkdtemp(join(tmpdir(), 'driftheal-static-'))
    try {
      await mkdir(join(root, 'assets'))
      await writeFile(join(root, 'index.html'), '<!doctype html><title>shell</title>')
      await writeFile(join(root, 'assets', 'app.js'), 'console.log("built")')
      const app = new Hono()
      registerStaticRoutes(app, root)

      const asset = await app.request('/assets/app.js')
      assert.equal(asset.status, 200)
      assert.match(await asset.text(), /console\.log/)
      assert.match(asset.headers.get('cache-control') ?? '', /immutable/)

      const navigation = await app.request('/settings/security', {
        headers: { accept: 'text/html' },
      })
      assert.equal(navigation.status, 200)
      assert.match(await navigation.text(), /<title>shell<\/title>/)

      for (const legalPath of ['/terms', '/privacy', '/disclaimer']) {
        const legalRes = await app.request(legalPath, { headers: { accept: 'text/html' } })
        assert.equal(legalRes.status, 200)
        assert.match(await legalRes.text(), /<title>shell<\/title>/)
        const botRes = await app.request(legalPath)
        assert.equal(botRes.status, 200)
      }

      const missingAsset = await app.request('/assets/missing.js', {
        headers: { accept: 'text/html' },
      })
      assert.equal(missingAsset.status, 404)
      assert.doesNotMatch(await missingAsset.text(), /<title>shell<\/title>/)

      const forbiddenExtension = await app.request('/.env', {
        headers: { accept: 'text/html' },
      })
      assert.equal(forbiddenExtension.status, 404)

      const missingApi = await app.request('/api/missing', {
        headers: { accept: 'text/html' },
      })
      assert.equal(missingApi.status, 404)
      assert.doesNotMatch(await missingApi.text(), /<title>shell<\/title>/)
    } finally {
      await rm(root, { recursive: true, force: true })
    }
  })
})
