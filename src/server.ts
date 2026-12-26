import { existsSync } from 'node:fs'
import { serve } from '@hono/node-server'
import { serveStatic } from '@hono/node-server/serve-static'
import pg from 'pg'
import { loadAiRuleSuggesterFromEnv } from './ai/suggest.ts'
import { createApp } from './app.ts'
import { loadTurnstileConfigFromEnv } from './auth/turnstile.ts'
import { generateMasterKey, parseMasterKey } from './crypto/secrets.ts'
import { processDueEvents } from './delivery/worker.ts'
import { createBrevoPasswordResetSender, loadBrevoEmailConfigFromEnv } from './notify/email.ts'
import { createTelegramNotifier, loadTelegramConfigFromEnv } from './notify/telegram.ts'
import { normalizeDatabaseUrl } from './db/config.ts'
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

let store: DriftHealStore
let pgPool: pg.Pool | null = null
if (process.env.DATABASE_URL) {
  pgPool = new pg.Pool({ connectionString: normalizeDatabaseUrl(process.env.DATABASE_URL) })
  await pgPool.query('SELECT 1')
  store = new PostgresStore(pgPool)
} else {
  console.warn('Warning: DATABASE_URL not set; using in-memory store for development')
  store = new MemoryStore()
}

let workerRunning = false
let workerRescheduleTimer: NodeJS.Timeout | null = null
let workerPendingKick = false

const scheduleWorker = (delayMs: number) => {
  if (workerRescheduleTimer) return
  workerRescheduleTimer = setTimeout(() => {
    workerRescheduleTimer = null
    void runWorker()
  }, delayMs)
  workerRescheduleTimer.unref()
}

// Drain queued work on demand instead of polling 24/7 so Neon can scale to zero when idle.
const suggestRule = loadAiRuleSuggesterFromEnv()
const telegram = loadTelegramConfigFromEnv()
const notifyDrift = telegram ? createTelegramNotifier(telegram) : undefined
const turnstile = loadTurnstileConfigFromEnv()
const brevoConfig = loadBrevoEmailConfigFromEnv()
const sendPasswordResetEmail = brevoConfig ? createBrevoPasswordResetSender(brevoConfig) : undefined

const runWorker = async () => {
  if (workerRunning) {
    workerPendingKick = true
    return
  }
  workerRunning = true
  let hasMoreWork = false
  try {
    const result = await processDueEvents({
      store,
      masterKey,
      urlPolicy: { allowHttpForDev },
      suggestRule,
      notifyDrift,
    })
    hasMoreWork = result.processed > 0 || result.retrying > 0
  } catch {
    hasMoreWork = true
  } finally {
    workerRunning = false
  }

  if (workerPendingKick) {
    workerPendingKick = false
    scheduleWorker(100)
  } else if (hasMoreWork) {
    scheduleWorker(5_000)
  }
}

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
  onEventAccepted: () => {
    void runWorker()
  },
})

if (existsSync('dist/public/index.html')) {
  app.use('/*', serveStatic({ root: './dist/public' }))
  app.get('*', serveStatic({ path: './dist/public/index.html' }))
}

scheduleWorker(500)

const retentionTimer = setInterval(() => {
  void store.purgeExpiredEvents(new Date().toISOString())
}, 6 * 60 * 60 * 1000)
retentionTimer.unref()

const server = serve({ fetch: app.fetch, port, hostname: '0.0.0.0' }, (info) => {
  console.log(`DriftHeal Proxy listening on http://0.0.0.0:${info.port}`)
})

const shutdown = () => {
  if (workerRescheduleTimer) clearTimeout(workerRescheduleTimer)
  clearInterval(retentionTimer)
  server.close(() => {
    if (pgPool) {
      void pgPool.end().finally(() => process.exit(0))
    } else {
      process.exit(0)
    }
  })
}
process.once('SIGTERM', shutdown)
process.once('SIGINT', shutdown)
