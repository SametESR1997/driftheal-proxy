import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { createApp } from './app.ts'
import { generateMasterKey } from './crypto/secrets.ts'
import { MemoryStore } from './store/memory.ts'

describe('OpenAPI specification parity', () => {
  it('documents every registered application route and HTTP method in docs/openapi.json', () => {
    const spec = JSON.parse(readFileSync('docs/openapi.json', 'utf8')) as {
      openapi: string
      info: { version: string }
      paths: Record<string, Record<string, unknown>>
    }
    assert.equal(spec.openapi, '3.1.0')
    assert.equal(spec.info.version, '0.7.3')

    const app = createApp({ store: new MemoryStore(), masterKey: generateMasterKey() })
    const normalize = (path: string) => path.replace(/:([A-Za-z0-9_]+)/g, '{$1}')
    const actualRoutes = new Set(
      app.routes
        .filter((route) => route.method !== 'ALL' && route.path !== '*' && !route.path.endsWith('/*'))
        .map((route) => `${route.method.toLowerCase()} ${normalize(route.path)}`),
    )
    const documentedRoutes = new Set<string>()
    for (const [path, methods] of Object.entries(spec.paths)) {
      for (const method of Object.keys(methods)) {
        documentedRoutes.add(`${method.toLowerCase()} ${path}`)
      }
    }

    const undocumented = [...actualRoutes].filter((route) => !documentedRoutes.has(route)).sort()
    const stale = [...documentedRoutes].filter((route) => !actualRoutes.has(route)).sort()
    assert.deepEqual(undocumented, [], `undocumented routes: ${undocumented.join(', ')}`)
    assert.deepEqual(stale, [], `stale OpenAPI routes: ${stale.join(', ')}`)
  })
})
