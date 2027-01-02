import { readdir, readFile } from 'node:fs/promises'
import { join, relative } from 'node:path'

const roots = ['src', 'packages/cli/src', 'web/src']
const inventory = new Map([
  ['src/ai/suggest.ts', 'SHA-256 cache keys for negative AI suggestion caching'],
  ['src/app-helpers.ts', 'HMAC-SHA256 cursor signatures; CSPRNG for recovery codes'],
  ['src/app.ts', 'master-key keyed login and reset-code digests'],
  ['src/auth/totp.ts', 'CSPRNG TOTP seed; RFC 6238 HMAC-SHA1; constant-time code comparison'],
  ['src/crypto/payload.ts', 'AES-256-GCM payload encryption with random 96-bit IV and AAD'],
  ['src/crypto/secrets.test.ts', 'Legacy v1 secret envelope test vectors'],
  ['src/crypto/secrets.ts', 'AES-256-GCM secret encryption with v2 AAD; scrypt passwords; SHA-256; CSPRNG; constant-time compare'],
  ['src/db/secret-rotation.test.ts', 'Legacy v1 secret rotation test vectors'],
  ['src/delivery/worker.ts', 'CSPRNG event identifiers'],
  ['src/schema/drift.ts', 'SHA-256 schema fingerprints'],
  ['src/store/memory.ts', 'CSPRNG identifiers in the in-memory test/development store'],
  ['src/store/parity-suite.ts', 'CSPRNG identifiers in shared store parity test suite'],
  ['src/store/postgres.live.test.ts', 'CSPRNG identifiers in live PostgreSQL integration tests'],
  ['src/store/postgres.ts', 'CSPRNG identifiers for persisted records'],
  ['src/tunnel/hub.ts', 'CSPRNG tunnel delivery correlation identifiers'],
  ['src/webhook/auth.ts', 'HMAC-SHA256, Ed25519 verification, SHA-256, constant-time comparison'],
  ['src/webhook/ingest.ts', 'SHA-256 raw-payload integrity digests'],
  ['src/app.test.ts', 'Test vectors and request fixtures'],
  ['src/tunnel/hub.test.ts', 'Tunnel test-token generation'],
  ['src/webhook/ingest.test.ts', 'Webhook signature test vectors'],
  ['src/webhook/providers.test.ts', 'Provider signature test vectors'],
  ['src/webhook/standard-webhooks.test.ts', 'Standard Webhooks signature test vectors'],
])

async function walk(directory) {
  const entries = await readdir(directory, { withFileTypes: true })
  const files = []
  for (const entry of entries) {
    const path = join(directory, entry.name)
    if (entry.isDirectory()) files.push(...await walk(path))
    else if (/\.(?:mjs|ts|tsx|js|jsx)$/.test(entry.name)) files.push(path)
  }
  return files
}

const discovered = new Set()
for (const root of roots) {
  for (const path of await walk(root)) {
    const source = await readFile(path, 'utf8')
    if (/from\s*['"](?:node:)?crypto(?:\/subtle)?['"]|require\(\s*['"](?:node:)?crypto(?:\/subtle)?['"]|import\(\s*['"](?:node:)?crypto(?:\/subtle)?['"]\)|\bcrypto\.subtle\b/.test(source)) {
      discovered.add(relative('.', path).replaceAll('\\', '/'))
    }
  }
}

const unexpected = [...discovered].filter((path) => !inventory.has(path)).sort()
const missing = [...inventory.keys()].filter((path) => !discovered.has(path)).sort()
if (unexpected.length || missing.length) {
  if (unexpected.length) console.error('Unreviewed cryptographic source files:', unexpected.join(', '))
  if (missing.length) console.error('Inventory entries no longer found:', missing.join(', '))
  process.exitCode = 1
} else {
  console.log(`Crypto inventory check passed: ${discovered.size} source and test files are registered.`)
}
