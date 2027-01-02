import { existsSync } from 'node:fs'
import { serve } from '@hono/node-server'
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
import { parseMaintenanceRetryAfterSec } from './maintenance.ts'
import { defaultLogger, sanitizeErrorCode } from './observability/logger.ts'
import { defaultMetrics } from './observability/metrics.ts'
import { MemoryStore } from './store/memory.ts'
import { PostgresStore } from './store/postgres.ts'
import type { DriftHealStore } from './store/types.ts'
import { closeJsonataWorkerPool } from './transform/jsonata.ts'
import { TunnelHub } from './tunnel/hub.ts'
import { registerStaticRoutes } from './web/static.ts'
import { MAX_HTTP_HEADER_BYTES } from './web/http.ts'

const port = Number(process.env.PORT ?? 3000)
const isProd = process.env.NODE_ENV === 'production'
const allowHttpForDev = !isProd && process.env.ALLOW_HTTP_TARGETS === '1'
// Default to maintenance mode in production unless the deployment explicitly sets MAINTENANCE_MODE=0.
const maintenanceMode =
  process.env.MAINTENANCE_MODE === undefined ? isProd : process.env.MAINTENANCE_MODE === '1'
const logger = defaultLogger

if (maintenanceMode) {
  const app = createApp({
    store: new MemoryStore(),
    masterKey: generateMasterKey(),
    secureCookies: isProd,
    trustProxy: process.env.TRUST_PROXY === '1',
    trustRealIpHeader: process.env.TRUST_REAL_IP_HEADER === '1',
    supportEmail: process.env.MAIL_SUPPORT_EMAIL?.trim() || undefined,
    logger,
    maintenanceMode: true,
    maintenanceRetryAfterSec: parseMaintenanceRetryAfterSec(process.env.MAINTENANCE_RETRY_AFTER_SEC),
  })
  const server = serve({
    fetch: app.fetch,
    port,
    hostname: '0.0.0.0',
    serverOptions: { maxHeaderSize: MAX_HTTP_HEADER_BYTES },
  }, (info) => {
    logger.info({
      component: 'server',
      operation: 'startup',
      outcome: 'maintenance_mode',
      message: `DriftHeal Proxy maintenance page listening on http://0.0.0.0:${info.port}`,
    })
  })
  const shutdown = () => {
    server.close(() => process.exit(0))
  }
  process.once('SIGTERM', shutdown)
  process.once('SIGINT', shutdown)
} else {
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
    pgPool = new pg.Pool({
      connectionString: normalizeDatabaseUrl(process.env.DATABASE_URL),
      max: 10,
      connectionTimeoutMillis: 5_000,
      idleTimeoutMillis: 30_000,
    })
    pgPool.on('error', (err) => {
      logger.error({
        component: 'db',
        operation: 'pool_error',
        outcome: 'error',
        errorCode: sanitizeErrorCode(err),
      })
    })
    await pgPool.query('SELECT 1')
    store = new PostgresStore(pgPool, payloadKeyRing)
  } else {
    if (isProd) {
      throw new Error('DATABASE_URL is required in production')
    }
    console.warn('Warning: DATABASE_URL not set; using in-memory store for development')
    store = new MemoryStore()
  }

  const purgeExpiredData = async () => {
    try {
      const purgedEvents = await store.purgeExpiredEvents(new Date().toISOString())
      if (purgedEvents > 0) {
        defaultMetrics.incCounter('driftheal_retention_purged_total', { outcome: 'events' }, purgedEvents)
      }
    } catch (err) {
      logger.error({
        component: 'retention',
        operation: 'purge_expired_events',
        outcome: 'error',
        errorCode: sanitizeErrorCode(err),
      })
    }
    try {
      const purgedSessions = await store.purgeExpiredSessions(new Date().toISOString())
      if (purgedSessions > 0) {
        defaultMetrics.incCounter('driftheal_retention_purged_total', { outcome: 'sessions' }, purgedSessions)
      }
    } catch (err) {
      logger.error({
        component: 'retention',
        operation: 'purge_expired_sessions',
        outcome: 'error',
        errorCode: sanitizeErrorCode(err),
      })
    }
  }
  await purgeExpiredData()

  const rawIdleRecoveryMs = Number(process.env.WORKER_IDLE_RECOVERY_INTERVAL_MS ?? 0)
  const workerIdleRecoveryMs =
    Number.isFinite(rawIdleRecoveryMs) && rawIdleRecoveryMs >= 5_000
      ? Math.floor(rawIdleRecoveryMs)
      : 0
  const rawLeaseMs = Number(process.env.WORKER_LEASE_MS ?? 60_000)
  const workerLeaseMs =
    Number.isFinite(rawLeaseMs) && rawLeaseMs >= 5_000 ? Math.floor(rawLeaseMs) : 60_000
  const rawProxyHops = Number(process.env.TRUSTED_PROXY_HOPS ?? 1)
  const trustedProxyHops =
    Number.isFinite(rawProxyHops) && rawProxyHops >= 1 ? Math.floor(rawProxyHops) : 1
  const parseOptionalPositiveInt = (raw: string | undefined): number | undefined => {
    if (!raw) return undefined
    const parsed = Number(raw)
    return Number.isInteger(parsed) && parsed > 0 ? parsed : undefined
  }
  const authRateLimitMax = parseOptionalPositiveInt(process.env.AUTH_RATE_LIMIT_MAX)
  const webhookRateLimitMax = parseOptionalPositiveInt(process.env.WEBHOOK_RATE_LIMIT_MAX)
  const webhookPreAuthRateLimitMax = parseOptionalPositiveInt(process.env.WEBHOOK_PRE_AUTH_RATE_LIMIT_MAX)
  const webhookAuthFailureRateLimitMax = parseOptionalPositiveInt(process.env.WEBHOOK_AUTH_FAILURE_RATE_LIMIT_MAX)
  const replayEventsRateLimitMax = parseOptionalPositiveInt(process.env.REPLAY_EVENTS_RATE_LIMIT_MAX)

  let shuttingDown = false
  const tunnelHub = new TunnelHub(store)
  let workerRunning = false
  let workerRescheduleTimer: NodeJS.Timeout | null = null
  let workerPendingKick = false
  let activeWorkerPromise: Promise<void> | null = null

  const scheduleWorker = (delayMs: number) => {
    if (shuttingDown) return
    if (workerRescheduleTimer) {
      clearTimeout(workerRescheduleTimer)
      workerRescheduleTimer = null
    }
    const clamped = Math.max(100, Math.min(delayMs, 24 * 60 * 60 * 1000))
    workerRescheduleTimer = setTimeout(() => {
      workerRescheduleTimer = null
      void runWorker()
    }, clamped)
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
    let nextWakeMs: number | null = null
    const work = (async () => {
      try {
        const nowIso = new Date().toISOString()
        await store.recoverExpiredLeases(nowIso)
        const result = await processDueEvents({
          store,
          masterKey,
          previousMasterKeys,
          leaseMs: workerLeaseMs,
          urlPolicy: { allowHttpForDev },
          suggestRule,
          notifyDrift,
          deliver: (input) => tunnelHub.deliver(input),
        })
        hasImmediateWork = result.processed > 0
        const [queueDepth, deadLetterDepth] = await Promise.all([
          store.countQueueEvents(),
          store.countDlqEvents(),
        ])
        defaultMetrics.setQueueDepth(queueDepth)
        defaultMetrics.setDeadLetterDepth(deadLetterDepth)
        if (!hasImmediateWork) {
          const nextAt = await store.findNextDueEventAt(new Date().toISOString())
          if (nextAt) {
            nextWakeMs = Math.max(1_000, Date.parse(nextAt) - Date.now())
          }
        }
      } catch (err) {
        logger.error({
          component: 'worker',
          operation: 'poll',
          outcome: 'error',
          errorCode: sanitizeErrorCode(err),
        })
        hasImmediateWork = false
        nextWakeMs = 15_000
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
    } else if (nextWakeMs !== null) {
      // Schedule a single timer aligned with the earliest retrying/leased event.
      scheduleWorker(nextWakeMs)
    }
    // When the queue is completely empty, stay idle so serverless Postgres (e.g. Neon) can sleep.
  }

  const metricsToken = process.env.METRICS_TOKEN?.trim() || undefined

  const app = createApp({
    store,
    masterKey,
    previousMasterKeys,
    secureCookies: isProd,
    trustProxy: process.env.TRUST_PROXY === '1',
    trustRealIpHeader: process.env.TRUST_REAL_IP_HEADER === '1',
    trustedProxyHops,
    authRateLimitMax,
    webhookRateLimitMax,
    webhookPreAuthRateLimitMax,
    webhookAuthFailureRateLimitMax,
    replayEventsRateLimitMax,
    urlPolicy: { allowHttpForDev },
    suggestRule,
    notifyDrift,
    telegram,
    turnstile,
    sendPasswordResetEmail,
    supportEmail: process.env.MAIL_SUPPORT_EMAIL?.trim() || undefined,
    metricsToken,
    metrics: defaultMetrics,
    logger,
    requireTotpMfa: true,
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

  if (existsSync('dist/public/index.html')) registerStaticRoutes(app, './dist/public')

  // Recover abandoned leases on startup and drain any due/retrying events.
  const recoveredAtStartup = await store.recoverExpiredLeases(new Date().toISOString())
  if (recoveredAtStartup > 0) {
    console.log(`Recovered ${recoveredAtStartup} expired event lease(s) on startup`)
  }
  scheduleWorker(250)

  // Optional periodic idle sweep for multi-instance always-on PostgreSQL deployments.
  // Disabled (0) by default so serverless PostgreSQL can scale to zero when the queue is empty.
  const workerPollTimer =
    workerIdleRecoveryMs > 0
      ? setInterval(() => {
          void runWorker()
        }, workerIdleRecoveryMs)
      : null
  workerPollTimer?.unref()

  const retentionTimer = setInterval(() => {
    void purgeExpiredData()
  }, 6 * 60 * 60 * 1000)
  retentionTimer.unref()

  const server = serve({
    fetch: app.fetch,
    port,
    hostname: '0.0.0.0',
    serverOptions: { maxHeaderSize: MAX_HTTP_HEADER_BYTES },
  }, (info) => {
    console.log(`DriftHeal Proxy listening on http://0.0.0.0:${info.port}`)
  })
  server.on('upgrade', (request, socket, head) => {
    void tunnelHub.handleUpgrade(request, socket, head)
      .then((handled) => { if (!handled) socket.destroy() })
      .catch(() => socket.destroy())
  })

  const shutdown = () => {
    if (shuttingDown) return
    shuttingDown = true
    if (workerRescheduleTimer) clearTimeout(workerRescheduleTimer)
    if (workerPollTimer) clearInterval(workerPollTimer)
    clearInterval(retentionTimer)
    tunnelHub.close()
    server.close(() => {
      const drain = activeWorkerPromise
        ? Promise.race([activeWorkerPromise, new Promise((resolve) => setTimeout(resolve, 5000))])
        : Promise.resolve()
      void drain.finally(async () => {
        await closeJsonataWorkerPool()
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
}
