/**
 * Local load & smoke benchmark harness for DriftHeal Proxy (zero extra dependencies).
 *
 * SAFETY: Runs exclusively against an in-process local Hono app and local mock target.
 * Never point this script at the public Render demo or any third-party endpoint.
 *
 * Usage:
 *   node scripts/load-test.ts --smoke
 *   node scripts/load-test.ts --full
 *   DATABASE_URL=postgresql://... node scripts/load-test.ts --smoke
 */
import { performance } from 'node:perf_hooks'
import { createHash, createHmac, generateKeyPairSync, randomUUID, sign, type KeyObject } from 'node:crypto'
import pg from 'pg'
import { createApp } from '../src/app.ts'
import { createPayloadKeyRing } from '../src/crypto/payload.ts'
import { encryptSecret, generateMasterKey, sha256Hex } from '../src/crypto/secrets.ts'
import { processDueEvents } from '../src/delivery/worker.ts'
import { MemoryStore } from '../src/store/memory.ts'
import { PostgresStore } from '../src/store/postgres.ts'
import type { DriftHealStore } from '../src/store/types.ts'
import { runSafeJsonataTransform } from '../src/transform/jsonata.ts'

const args = new Set(process.argv.slice(2))
const isFull = args.has('--full')
const databaseUrl = process.env.DATABASE_URL

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1))
  return Number(sorted[idx].toFixed(2))
}

function summarize(name: string, durations: number[], okCount: number, failCount: number, elapsedMs: number) {
  const sorted = [...durations].sort((a, b) => a - b)
  const avg = sorted.length > 0 ? sorted.reduce((a, b) => a + b, 0) / sorted.length : 0
  const rps = elapsedMs > 0 ? (sorted.length / elapsedMs) * 1000 : 0
  return {
    scenario: name,
    requests: sorted.length,
    ok: okCount,
    failed: failCount,
    rps: Number(rps.toFixed(1)),
    avgMs: Number(avg.toFixed(2)),
    p50Ms: percentile(sorted, 50),
    p95Ms: percentile(sorted, 95),
    p99Ms: percentile(sorted, 99),
    elapsedMs: Number(elapsedMs.toFixed(1)),
  }
}

async function runPool<T>(
  total: number,
  concurrency: number,
  task: (index: number) => Promise<T>,
): Promise<T[]> {
  const results = new Array<T>(total)
  let next = 0
  const workers = Array.from({ length: Math.min(concurrency, total) }, async () => {
    while (true) {
      const idx = next++
      if (idx >= total) break
      results[idx] = await task(idx)
    }
  })
  await Promise.all(workers)
  return results
}

async function main() {
  const masterKey = generateMasterKey()
  const keyRing = createPayloadKeyRing(masterKey)
  let pgPool: pg.Pool | null = null
  let store: DriftHealStore
  if (databaseUrl) {
    pgPool = new pg.Pool({ connectionString: databaseUrl, max: isFull ? 20 : 10 })
    store = new PostgresStore(pgPool, keyRing)
  } else {
    store = new MemoryStore()
  }

  const cpuStart = process.cpuUsage()
  let peakRssMb = process.memoryUsage().rss / (1024 * 1024)
  const sampleMem = () => {
    const rss = process.memoryUsage().rss / (1024 * 1024)
    if (rss > peakRssMb) peakRssMb = rss
  }

  const reports: Array<Record<string, unknown>> = []
  let createdUserId: string | null = null
  try {
    const suffix = Date.now().toString(36)
    const user = await store.createUser({
      email: `load-${suffix}@example.com`,
      name: 'Load Tester',
      passwordHash: 'salt:hash',
    })
    createdUserId = user.id
    const secret = 'load-test-webhook-secret'
    const endpointId = randomUUID()
    const endpoint = await store.createEndpoint({
      id: endpointId,
      ownerId: user.id,
      name: 'Load EP',
      provider: 'custom',
      targetUrl: 'https://hooks.example.com/load',
      authType: 'shared_secret',
      authConfigEncrypted: encryptSecret(
        JSON.stringify({ type: 'shared_secret', headerName: 'x-webhook-secret', secret }),
        masterKey,
        { scope: 'endpoint', id: endpointId, ownerId: user.id, purpose: 'auth_config' },
      ),
      targetSecretEncrypted: null,
      mode: 'safe',
      goldenSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['id', 'totalAmount'],
        properties: { id: { type: 'string' }, totalAmount: { type: 'number' } },
      },
      maskPaths: [],
      retentionDays: 1,
      maxBodyBytes: 1024 * 1024,
    })

    const app = createApp({
      store,
      masterKey,
      webhookRateLimitMax: 100_000,
      authRateLimitMax: 100_000,
      logger: { debug() {}, info() {}, warn() {}, error() {} },
    })

    // A. Webhook ingestion benchmark
    // Pre-seed a fixed idempotency key so concurrent duplicate checks are deterministic.
    const dupKey = `dup_seed_${suffix}`
    const seedRes = await app.request(`/w/${endpoint.id}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-webhook-secret': secret,
        'x-idempotency-key': dupKey,
      },
      body: JSON.stringify({ id: dupKey, totalAmount: 10 }),
    })
    if (seedRes.status !== 202) {
      throw new Error(`Failed to seed idempotency key: HTTP ${seedRes.status}`)
    }

    const ingestTotal = isFull ? 400 : 60
    const ingestConc = isFull ? 20 : 8
    const ingestDurations: number[] = []
    let ingestOk = 0
    let ingestFail = 0
    const ingestStart = performance.now()
    await runPool(ingestTotal, ingestConc, async (i) => {
      const t0 = performance.now()
      let body: string
      let reqSecret = secret
      let idemHeader: string | undefined
      let expectedStatus = 202

      if (i % 10 === 1) {
        reqSecret = 'wrong-secret'
        body = JSON.stringify({ id: `bad_${i}`, totalAmount: 1 })
        expectedStatus = 401
      } else if (i % 10 === 2) {
        body = JSON.stringify({ id: `big_${i}`, pad: 'x'.repeat(1024 * 1024 + 32) })
        expectedStatus = 413
      } else if (i % 10 === 3) {
        idemHeader = dupKey
        body = JSON.stringify({ id: dupKey, totalAmount: 10 })
        expectedStatus = 200
      } else {
        body = JSON.stringify({ id: `ok_${suffix}_${i}`, totalAmount: i + 1 })
      }

      const headers: Record<string, string> = {
        'content-type': 'application/json',
        'x-webhook-secret': reqSecret,
      }
      if (idemHeader) headers['x-idempotency-key'] = idemHeader

      const res = await app.request(`/w/${endpoint.id}`, {
        method: 'POST',
        headers,
        body,
      })
      ingestDurations.push(performance.now() - t0)
      if (res.status === expectedStatus) ingestOk += 1
      else ingestFail += 1
      if (i % 20 === 0) sampleMem()
    })
    reports.push(summarize('webhook_ingestion', ingestDurations, ingestOk, ingestFail, performance.now() - ingestStart))

    // Measure Standard Webhooks algorithms separately because Ed25519 verification has a different CPU profile.
    for (const algorithm of ['v1', 'v2a'] as const) {
      const standardEndpointId = `std-${algorithm}-${suffix}`
      let currentKey: string
      let secretBytes: Buffer | undefined
      let privateKey: KeyObject | undefined
      if (algorithm === 'v1') {
        secretBytes = Buffer.alloc(32, 17)
        currentKey = `whsec_${secretBytes.toString('base64')}`
      } else {
        const pair = generateKeyPairSync('ed25519')
        privateKey = pair.privateKey
        const publicDer = pair.publicKey.export({ format: 'der', type: 'spki' })
        currentKey = `whpk_${Buffer.from(publicDer).subarray(-32).toString('base64')}`
      }
      const stdDbId = randomUUID()
      const standardEndpoint = await store.createEndpoint({
        id: stdDbId,
        ownerId: user.id,
        name: `Standard ${algorithm.toUpperCase()} load test`,
        provider: 'standard_webhooks',
        targetUrl: 'https://hooks.example.com/load-standard',
        authType: 'standard_webhooks',
        authConfigEncrypted: encryptSecret(JSON.stringify({
          type: 'standard_webhooks', algorithm, currentKey,
          ...(algorithm === 'v2a' ? { endpointId: standardEndpointId } : {}),
        }), masterKey, { scope: 'endpoint', id: stdDbId, ownerId: user.id, purpose: 'auth_config' }),
        targetSecretEncrypted: null,
        mode: 'safe',
        goldenSchema: null,
        maskPaths: [],
        retentionDays: 1,
        maxBodyBytes: 1024 * 1024,
      })
      const standardTotal = isFull ? 1000 : 60
      const standardConcurrency = isFull ? 20 : 8
      const durations: number[] = []
      let okCount = 0
      let failCount = 0
      const start = performance.now()
      await runPool(standardTotal, standardConcurrency, async (i) => {
        const t0 = performance.now()
        const id = `msg_${algorithm}_${suffix}_${i}`
        const timestamp = String(Math.floor(Date.now() / 1000))
        const rawBody = Buffer.from(JSON.stringify({ id, type: 'load.test', sequence: i }))
        const prefix = algorithm === 'v2a' ? `${standardEndpointId}.${id}.${timestamp}.` : `${id}.${timestamp}.`
        const signingContent = Buffer.concat([Buffer.from(prefix), rawBody])
        const signature = algorithm === 'v1'
          ? createHmac('sha256', secretBytes!).update(signingContent).digest('base64')
          : sign(null, createHash('sha256').update(signingContent).digest(), privateKey!).toString('base64')
        const response = await app.request(`/w/${standardEndpoint.id}`, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'webhook-id': id,
            'webhook-timestamp': timestamp,
            'webhook-signature': `${algorithm},${signature}`,
          },
          body: rawBody,
        })
        durations.push(performance.now() - t0)
        if (response.status === 202) okCount += 1
        else failCount += 1
        if (i % 20 === 0) sampleMem()
      })
      reports.push(summarize(`standard_webhooks_${algorithm}`, durations, okCount, failCount, performance.now() - start))
    }

    // B. Worker delivery drain (with mixed 200 and 500 responses)
    const workerDurations: number[] = []
    let workerOk = 0
    let workerFail = 0
    let drained = 0
    const workerStart = performance.now()
    for (let round = 0; round < (isFull ? 30 : 10); round += 1) {
      const t0 = performance.now()
      const res = await processDueEvents(
        {
          store,
          masterKey,
          maxAttempts: 2,
          baseRetryDelayMs: 1,
          logger: { debug() {}, info() {}, warn() {}, error() {} },
          deliver: async (input) => {
            const fail = input.eventId.endsWith('0')
            return fail
              ? { ok: false, statusCode: 500, errorCode: 'http_500', durationMs: 2 }
              : { ok: true, statusCode: 200, errorCode: null, durationMs: 2 }
          },
          nowMs: () => Date.now() + round * 10_000,
        },
        50,
      )
      workerDurations.push(performance.now() - t0)
      drained += res.processed
      workerOk += res.processed
      if (res.processed === 0) break
      sampleMem()
    }
    if (drained === 0) workerFail += 1
    reports.push({
      ...summarize('delivery_worker_rounds', workerDurations, workerOk, workerFail, performance.now() - workerStart),
      eventsProcessed: drained,
    })

    // C. Safe JSONata transform engine (valid + forbidden + oversized)
    const txTotal = isFull ? 24 : 6
    const txDurations: number[] = []
    let txOk = 0
    let txFail = 0
    const txStart = performance.now()
    await runPool(txTotal, 3, async (i) => {
      const t0 = performance.now()
      const mode = i % 3
      const result =
        mode === 0
          ? await runSafeJsonataTransform({
              expression: '{ "id": id, "totalAmount": total_amount }',
              payload: { id: `tx_${i}`, total_amount: i + 1 },
              goldenSchema: endpoint.goldenSchema!,
            })
          : mode === 1
            ? await runSafeJsonataTransform({
                expression: '$eval("1+1")',
                payload: { id: `tx_${i}`, total_amount: 1 },
                goldenSchema: endpoint.goldenSchema!,
              })
            : await runSafeJsonataTransform({
                expression: '{ "id": id, "totalAmount": total_amount }',
                payload: { id: `tx_${i}`, total_amount: 'bad-type' },
                goldenSchema: endpoint.goldenSchema!,
              })
      txDurations.push(performance.now() - t0)
      const expectedOk = mode === 0
      if (result.ok === expectedOk) txOk += 1
      else txFail += 1
      sampleMem()
    })
    reports.push(summarize('jsonata_sandbox', txDurations, txOk, txFail, performance.now() - txStart))
  } finally {
    // D. Cleanup generated data when running on PostgreSQL even if an earlier phase failed.
    if (pgPool) {
      if (createdUserId) {
        await store.eraseUserAccount(createdUserId, sha256Hex(createdUserId), new Date().toISOString()).catch(() => {})
      }
      await pgPool.end()
    }
  }

  sampleMem()
  const cpuDiff = process.cpuUsage(cpuStart)
  const output = {
    mode: isFull ? 'full' : 'smoke',
    store: databaseUrl ? 'postgres' : 'memory',
    nodeVersion: process.version,
    peakRssMb: Number(peakRssMb.toFixed(1)),
    cpuUserMs: Number((cpuDiff.user / 1000).toFixed(1)),
    cpuSystemMs: Number((cpuDiff.system / 1000).toFixed(1)),
    scenarios: reports,
  }
  console.log(JSON.stringify(output, null, 2))
  const totalFailures = reports.reduce((acc, r) => acc + Number(r.failed ?? 0), 0)
  if (totalFailures > 0) {
    process.exitCode = 1
  }
}

await main()
