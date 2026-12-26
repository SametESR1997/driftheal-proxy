import { existsSync } from 'node:fs'
import { serve } from '@hono/node-server'
import { serveStatic } from '@hono/node-server/serve-static'
import pg from 'pg'
import { loadAiRuleSuggesterFromEnv } from './ai/suggest.ts'
import { createApp } from './app.ts'
import { loadTurnstileConfigFromEnv } from './auth/turnstile.ts'
import { createPayloadKeyRing, parsePreviousMasterKeys } from './crypto/payload.ts'
import { generateMasterKey, parseMasterKey } from './crypto/secrets.ts'
import { processDueEvents } from './delivery/worker.ts'
import { createBrevoPasswordResetSender, loadBrevoEmailConfigFromEnv } from './notify/email.ts'
import { createTelegramNotifier, loadTelegramConfigFromEnv } from './notify/telegram.ts'
import { normalizeDatabaseUrl } from './db/config.ts'
import { defaultLogger, sanitizeErrorCode } from './observability/logger.ts'
import { defaultMetrics } from './observability/metrics.ts'
import { MemoryStore } from './store/memory.ts'
import { PostgresStore } from './store/postgres.ts'
import type { DriftHealStore } from './store/types.ts'

const port = Number(process.env.PORT ?? 3000)
const isProd = process.env.NODE_ENV === 'production'
const allowHttpForDev = !isProd && process.env.ALLOW_HTTP_TARGETS === '1'

const masterKey = process.env.DRIFTHEAL_MASTER_KEY
  ? parseMasterKey(process.env.DRIFTHEAL_MASTER_KEY)
  : (() => {
      if (isProd) {
        throw new Error('DRIFTHEAL_MASTER_KEY is required in production')
      }
      console.warn('Warning: using ephemeral DRIFTHEAL_MASTER_KEY for development')
      return generateMasterKey()
    })()

const previousMasterKeys = parsePreviousMasterKeys(process.env.DRIFTHEAL_PREVIOUS_MASTER_KEYS)
const payloadKeyRing = createPayloadKeyRing(masterKey, previousMasterKeys)

let store: DriftHealStore
let pgPool: pg.Pool | null = null
if (process.env.DATABASE_URL) {
  pgPool = new pg.Pool({ connectionString: normalizeDatabaseUrl(process.env.DATABASE_URL) })
  await pgPool.query('SELECT 1')
  store = new PostgresStore(pgPool, payloadKeyRing)
} else {
  console.warn('Warning: DATABASE_URL not set; using in-memory store for development')
  store = new MemoryStore()
}

const rawPollMs = Number(process.env.WORKER_POLL_INTERVAL_MS ?? 15_000)
const workerPollIntervalMs =
  Number.isFinite(rawPollMs) && rawPollMs >= 1_000 ? Math.floor(rawPollMs) : 15_000
const rawLeaseMs = Number(process.env.WORKER_LEASE_MS ?? 60_000)
const workerLeaseMs =
  Number.isFinite(rawLeaseMs) && rawLeaseMs >= 5_000 ? Math.floor(rawLeaseMs) : 60_000

let shuttingDown = false
let workerRunning = false
let workerRescheduleTimer: NodeJS.Timeout | null = null
let workerPendingKick = false
let activeWorkerPromise: Promise<void> | null = null

const scheduleWorker = (delayMs: number) => {
  if (shuttingDown || workerRescheduleTimer) return
  workerRescheduleTimer = setTimeout(() => {
    workerRescheduleTimer = null
    void runWorker()
  }, delayMs)
  workerRescheduleTimer.unref()
}

const suggestRule = loadAiRuleSuggesterFromEnv()
const telegram = loadTelegramConfigFromEnv()
const notifyDrift = telegram ? createTelegramNotifier(telegram) : undefined
const turnstile = loadTurnstileConfigFromEnv()
const brevoConfig = loadBrevoEmailConfigFromEnv()
const sendPasswordResetEmail = brevoConfig ? createBrevoPasswordResetSender(brevoConfig) : undefined

const runWorker = async () => {
  if (shuttingDown) return
  if (workerRunning) {
    workerPendingKick = true
    return
  }
  workerRunning = true
  let hasImmediateWork = false
  const work = (async () => {
    try {
      await store.recoverExpiredLeases(new Date().toISOString())
      const result = await processDueEvents({
        store,
        masterKey,
        leaseMs: workerLeaseMs,
        urlPolicy: { allowHttpForDev },
        suggestRule,
        notifyDrift,
      })
      hasImmediateWork = result.processed > 0
      defaultMetrics.setQueueDepth(result.retrying)
    } catch (err) {
      logger.error({
        component: 'worker',
        operation: 'poll',
        outcome: 'error',
        errorCode: sanitizeErrorCode(err),
      })
      hasImmediateWork = false
    } finally {
      workerRunning = false
      activeWorkerPromise = null
    }
  })()
  activeWorkerPromise = work
  await work

  if (shuttingDown) return
  if (workerPendingKick || hasImmediateWork) {
    workerPendingKick = false
    scheduleWorker(100)
  }
}

const logger = defaultLogger
const metricsToken = process.env.METRICS_TOKEN?.trim() || undefined

const app = createApp({
  store,
  masterKey,
  secureCookies: isProd,
  trustProxy: process.env.TRUST_PROXY === '1',
  urlPolicy: { allowHttpForDev },
  suggestRule,
  notifyDrift,
  telegram,
  turnstile,
  sendPasswordResetEmail,
  metricsToken,
  metrics: defaultMetrics,
  logger,
  checkReady: pgPool
    ? async () => {
        await pgPool.query('SELECT 1')
        return true
      }
    : undefined,
  onEventAccepted: () => {
    void runWorker()
  },
})

if (existsSync('dist/public/index.html')) {
  app.use('/*', serveStatic({ root: './dist/public' }))
  app.get('*', serveStatic({ path: './dist/public/index.html' }))
}

// Recover abandoned leases on startup and poll on a bounded interval so retries always run.
const recoveredAtStartup = await store.recoverExpiredLeases(new Date().toISOString())
if (recoveredAtStartup > 0) {
  console.log(`Recovered ${recoveredAtStartup} expired event lease(s) on startup`)
}
scheduleWorker(250)

const workerPollTimer = setInterval(() => {
  void runWorker()
}, workerPollIntervalMs)
workerPollTimer.unref()

const retentionTimer = setInterval(() => {
  void store.purgeExpiredEvents(new Date().toISOString())
}, 6 * 60 * 60 * 1000)
retentionTimer.unref()

const server = serve({ fetch: app.fetch, port, hostname: '0.0.0.0' }, (info) => {
  console.log(`DriftHeal Proxy listening on http://0.0.0.0:${info.port}`)
})

const shutdown = () => {
  if (shuttingDown) return
  shuttingDown = true
  if (workerRescheduleTimer) clearTimeout(workerRescheduleTimer)
  clearInterval(workerPollTimer)
  clearInterval(retentionTimer)
  server.close(() => {
    const drain = activeWorkerPromise
      ? Promise.race([activeWorkerPromise, new Promise((resolve) => setTimeout(resolve, 5000))])
      : Promise.resolve()
    void drain.finally(() => {
      if (pgPool) {
        void pgPool.end().finally(() => process.exit(0))
      } else {
        process.exit(0)
      }
    })
  })
}
process.once('SIGTERM', shutdown)
process.once('SIGINT', shutdown)
