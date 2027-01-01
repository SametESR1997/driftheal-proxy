import { createHmac, randomBytes, randomInt } from 'node:crypto'
import { Hono, type Context } from 'hono'
import type { HttpBindings } from '@hono/node-server'
import { bodyLimit } from 'hono/body-limit'
import { deleteCookie, getCookie, setCookie } from 'hono/cookie'
import { HTTPException } from 'hono/http-exception'
import { requestId } from 'hono/request-id'
import { secureHeaders } from 'hono/secure-headers'
import { timeout } from 'hono/timeout'
import type { RuleSuggester } from './ai/suggest.ts'
import { isCommonPassword } from './auth/password-policy.ts'
import { createTotpUri, generateTotpSecret, matchTotpCounter } from './auth/totp.ts'
import { verifyTurnstileToken, type TurnstileConfig } from './auth/turnstile.ts'
import { translate, translatePlural } from './i18n.ts'
import {
  decryptSecretWithKeyRing,
  encryptSecret,
  generateSessionToken,
  hashPassword,
  sha256Hex,
  verifyPassword,
} from './crypto/secrets.ts'
import type { PasswordResetEmailSender } from './notify/email.ts'
import {
  answerTelegramCallback,
  parseTelegramCallback,
  verifyTelegramSecret,
  type DriftNotifier,
  type TelegramConfig,
} from './notify/telegram.ts'
import { validateTargetUrlSyntax, type TargetUrlPolicy } from './delivery/ssrf.ts'
import { processDueEvents, replayEvent, type DeliverFn } from './delivery/worker.ts'
import { inferGoldenSchema, isValidJsonSchema, type JsonSchema } from './schema/drift.ts'
import { createRateLimiter } from './middleware/rateLimit.ts'
import {
  GITHUB_REPO_URL,
  MAINTENANCE_HTML,
  MAINTENANCE_MESSAGE,
  MAINTENANCE_RETRY_AFTER_SEC,
  isJsonMaintenancePath,
} from './maintenance.ts'
import { defaultLogger, sanitizeErrorCode, type Logger } from './observability/logger.ts'
import { defaultMetrics, type MetricsRegistry } from './observability/metrics.ts'
import type { ApiTokenScope, DriftHealStore, EndpointMode, EndpointRecord, EventStatus, WebhookEventRecord } from './store/types.ts'
import { API_TOKEN_SCOPES, MAX_ENDPOINTS_PER_OWNER } from './store/types.ts'
import { runSafeJsonataTransform } from './transform/jsonata.ts'
import {
  isValidHttpHeaderName,
  isValidStandardWebhooksConfig,
  safeEqual,
  type EndpointAuthConfig,
  type Provider,
} from './webhook/auth.ts'
import { DEFAULT_MAX_BODY_BYTES, ingestWebhook } from './webhook/ingest.ts'
import { maskForLogOrAi, validateMaskPaths } from './webhook/mask.ts'
import { APP_VERSION } from './version.ts'
import { isLocale } from './locale.ts'

const LEGACY_SESSION_COOKIE = 'dh_session'
const DEVELOPMENT_SESSION_COOKIE = 'dh_session_dev'
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000
const RESET_CODE_TTL_MS = 10 * 60 * 1000
const RESET_CODE_MAX_ATTEMPTS = 5
const RESET_CODE_RE = /^\d{6}$/
const VALID_PROVIDERS = new Set<Provider>(['custom', 'n8n', 'make', 'zapier', 'shopify', 'stripe', 'standard_webhooks'])
const VALID_MODES = new Set<EndpointMode>(['safe', 'auto_heal'])
const VALID_EVENT_STATUSES = new Set<EventStatus>([
  'accepted',
  'valid',
  'healed',
  'drift_detected',
  'delivered',
  'retrying',
  'dlq',
  'erased',
])

const EVENT_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'

function createRecoveryCodes(): string[] {
  return Array.from({ length: 10 }, () => {
    // 26 base32 characters carry 130 bits, so a plain SHA-256 lookup hash is safe.
    const raw = [...randomBytes(26)].map((byte) => RECOVERY_ALPHABET[byte & 31]).join('')
    return `${raw.slice(0, 8)}-${raw.slice(8, 17)}-${raw.slice(17)}`
  })
}

function normalizeRecoveryCode(value: string): string | null {
  const normalized = value.toUpperCase().replace(/[\s-]/g, '')
  return /^[A-HJ-NP-Z2-9]{26}$/.test(normalized) ? normalized : null
}

function sessionDeviceLabel(userAgent: string): string {
  const browser = /Edg\//.test(userAgent) ? 'Edge' : /Firefox\//.test(userAgent) ? 'Firefox' : /Chrome\//.test(userAgent) ? 'Chrome' : /Safari\//.test(userAgent) ? 'Safari' : 'Browser'
  const platform = /Android/.test(userAgent) ? 'Android' : /iPhone|iPad|iPod/.test(userAgent) ? 'iOS' : /Windows/.test(userAgent) ? 'Windows' : /Mac OS X/.test(userAgent) ? 'macOS' : /Linux/.test(userAgent) ? 'Linux' : ''
  return platform ? `${browser} on ${platform}` : browser
}

function encodeEventCursor(ownerId: string, receivedAtIso: string, id: string, key: Buffer): string {
  const payload = Buffer.from(JSON.stringify({ ownerId, receivedAtIso, id })).toString('base64url')
  const signature = createHmac('sha256', key).update(payload).digest('base64url')
  return `${payload}.${signature}`
}

function decodeEventCursor(value: string, ownerId: string, key: Buffer): { receivedAtIso: string; id: string } | null {
  if (value.length > 2048) return null
  const [payload, signature, extra] = value.split('.')
  if (!payload || !signature || extra !== undefined) return null
  const expected = createHmac('sha256', key).update(payload).digest('base64url')
  if (!safeEqual(signature, expected)) return null
  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as Record<string, unknown>
    if (parsed.ownerId !== ownerId || typeof parsed.receivedAtIso !== 'string' ||
        typeof parsed.id !== 'string' || !EVENT_ID_RE.test(parsed.id) ||
        !Number.isFinite(Date.parse(parsed.receivedAtIso))) return null
    return { receivedAtIso: new Date(parsed.receivedAtIso).toISOString(), id: parsed.id }
  } catch {
    return null
  }
}

export interface AppConfig {
  store: DriftHealStore
  masterKey: Buffer
  previousMasterKeys?: Buffer[]
  secureCookies?: boolean
  urlPolicy?: TargetUrlPolicy
  deliver?: DeliverFn
  suggestRule?: RuleSuggester
  notifyDrift?: DriftNotifier
  telegram?: TelegramConfig
  turnstile?: TurnstileConfig
  supportEmail?: string
  sendPasswordResetEmail?: PasswordResetEmailSender
  nowMs?: () => number
  processImmediately?: boolean
  onEventAccepted?: () => void
  trustProxy?: boolean
  trustedProxyHops?: number
  authRateLimitMax?: number
  webhookRateLimitMax?: number
  webhookAuthFailureRateLimitMax?: number
  checkReady?: () => Promise<boolean>
  metricsToken?: string
  metrics?: MetricsRegistry
  logger?: Logger
  maintenanceMode?: boolean
  requireTotpMfa?: boolean
}

type AppEnv = {
  Bindings: HttpBindings
  Variables: {
    userId: string
    sessionTokenHash: string
    authKind: 'session' | 'api_token'
    apiTokenScopes: ApiTokenScope[]
    mfaEnabled: boolean
    sessionId: string
  }
}

function sanitizeEndpoint(ep: EndpointRecord, masterKey?: Buffer, previousMasterKeys: Buffer[] = []) {
  let standardAuth: Partial<{ algorithm: 'v1' | 'v2a'; endpointId: string }> = {}
  if (ep.authType === 'standard_webhooks' && ep.authConfigEncrypted && masterKey) {
    try {
      const auth = JSON.parse(decryptSecretWithKeyRing(ep.authConfigEncrypted, masterKey, previousMasterKeys)) as {
        algorithm?: 'v1' | 'v2a'; endpointId?: string
      }
      standardAuth = { algorithm: auth.algorithm, endpointId: auth.endpointId }
    } catch {
      standardAuth = {}
    }
  }
  return {
    id: ep.id,
    name: ep.name,
    provider: ep.provider,
    targetKind: ep.targetKind,
    proxyPath: `/w/${ep.id}`,
    targetUrl: ep.targetUrl,
    authType: ep.authType,
    authConfigured: Boolean(ep.authConfigEncrypted),
    authAlgorithm: standardAuth.algorithm,
    authEndpointId: standardAuth.endpointId,
    targetSecretConfigured: Boolean(ep.targetSecretEncrypted),
    mode: ep.mode,
    goldenSchema: ep.goldenSchema,
    maskPaths: ep.maskPaths ?? [],
    driftPolicy: ep.driftPolicy ?? 'hold',
    active: ep.active,
    retentionDays: ep.retentionDays,
    maxBodyBytes: ep.maxBodyBytes,
    createdAtIso: ep.createdAtIso,
    updatedAtIso: ep.updatedAtIso,
  }
}

function normalizeSupportEmail(value?: string): string | null {
  const email = value?.trim() ?? ''
  return email.length <= 254 && /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(email) ? email : null
}

function sanitizeEvent(ev: WebhookEventRecord, customMaskPaths: string[] = []) {
  let maskedPayload: unknown = null
  if (ev.status !== 'erased' && ev.rawBody.byteLength > 0) {
    try {
      const parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(ev.rawBody))
      maskedPayload = maskForLogOrAi(parsed, { customPaths: customMaskPaths })
    } catch {
      maskedPayload = '[UNPARSEABLE]'
    }
  }
  return {
    id: ev.id,
    endpointId: ev.endpointId,
    provider: ev.provider,
    status: ev.status,
    authMethod: ev.authMethod,
    idempotencyKey: ev.idempotencyKey,
    schemaFingerprint: ev.schemaFingerprint,
    driftSummary: ev.driftSummary,
    ruleId: ev.ruleId,
    healDecision: ev.healDecision,
    attemptCount: ev.attemptCount,
    nextAttemptAtIso: ev.nextAttemptAtIso,
    lastError: ev.lastError,
    receivedAtIso: ev.receivedAtIso,
    expiresAtIso: ev.expiresAtIso,
    erasedAtIso: ev.erasedAtIso,
    safeHeaders: ev.safeHeaders,
    maskedPayload,
    maskedTransformedBody:
      ev.transformedBody !== null
        ? maskForLogOrAi(ev.transformedBody, { customPaths: customMaskPaths })
        : null,
  }
}

function parseAuthInput(input: unknown): EndpointAuthConfig | null {
  if (!input || typeof input !== 'object') return null
  const raw = input as Record<string, unknown>
  switch (raw.type) {
    case 'shared_secret':
      if (typeof raw.secret !== 'string' || raw.secret.length === 0) return null
      if (typeof raw.headerName === 'string' && raw.headerName.trim() &&
          !isValidHttpHeaderName(raw.headerName.trim())) return null
      return {
        type: 'shared_secret',
        headerName:
          typeof raw.headerName === 'string' && raw.headerName.trim()
            ? raw.headerName.trim().toLowerCase()
            : 'x-webhook-secret',
        secret: raw.secret,
      }
    case 'bearer':
      if (typeof raw.secret !== 'string' || raw.secret.length === 0) return null
      return { type: 'bearer', secret: raw.secret }
    case 'basic':
      if (
        typeof raw.username !== 'string' ||
        raw.username.length === 0 ||
        typeof raw.password !== 'string' ||
        raw.password.length === 0
      ) {
        return null
      }
      return { type: 'basic', username: raw.username, password: raw.password }
    case 'shopify_hmac':
      if (typeof raw.secret !== 'string' || raw.secret.length === 0) return null
      return { type: 'shopify_hmac', secret: raw.secret }
    case 'stripe_signature':
      if (typeof raw.secret !== 'string' || raw.secret.length === 0) return null
      return {
        type: 'stripe_signature',
        secret: raw.secret,
        toleranceSec:
          typeof raw.toleranceSec === 'number' && raw.toleranceSec > 0 && raw.toleranceSec <= 3600
            ? Math.floor(raw.toleranceSec)
            : undefined,
      }
    case 'standard_webhooks': {
      if (raw.algorithm !== 'v1' && raw.algorithm !== 'v2a') return null
      if (typeof raw.currentKey !== 'string') return null
      if (raw.previousKeys !== undefined &&
          (!Array.isArray(raw.previousKeys) || raw.previousKeys.some((key) => typeof key !== 'string'))) return null
      const config: Extract<EndpointAuthConfig, { type: 'standard_webhooks' }> = {
        type: 'standard_webhooks',
        algorithm: raw.algorithm,
        currentKey: raw.currentKey,
        previousKeys: Array.isArray(raw.previousKeys) && raw.previousKeys.every((key) => typeof key === 'string')
          ? raw.previousKeys as string[]
          : undefined,
        endpointId: typeof raw.endpointId === 'string' ? raw.endpointId : undefined,
        toleranceSec: typeof raw.toleranceSec === 'number' ? raw.toleranceSec : undefined,
      }
      return isValidStandardWebhooksConfig(config) ? config : null
    }
    default:
      return null
  }
}

async function readJsonBody(c: { req: { text(): Promise<string> } }): Promise<Record<string, unknown> | null> {
  try {
    const parsed = JSON.parse(await c.req.text())
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null
  } catch {
    return null
  }
}

export function createApp(config: AppConfig): Hono<AppEnv> {
  const { store, masterKey } = config
  const previousMasterKeys = config.previousMasterKeys ?? []
  const nowMs = config.nowMs ?? Date.now
  const secureCookies = config.secureCookies ?? false
  const trustProxy = config.trustProxy ?? false
  const trustedProxyHops =
    typeof config.trustedProxyHops === 'number' &&
    Number.isFinite(config.trustedProxyHops) &&
    config.trustedProxyHops >= 1
      ? Math.floor(config.trustedProxyHops)
      : 1
  const metrics = config.metrics ?? defaultMetrics
  const logger = config.logger ?? defaultLogger
  const dummyPasswordHash = hashPassword(randomBytes(32).toString('hex'))
  const sessionCookieName = secureCookies ? '__Host-dh_session' : DEVELOPMENT_SESSION_COOKIE
  const clearLegacySessionCookie = (c: Context<AppEnv>) =>
    deleteCookie(c, LEGACY_SESSION_COOKIE, { path: '/', secure: secureCookies, sameSite: 'Lax' })
  const loginUserRef = (email: string) =>
    createHmac('sha256', masterKey).update(`auth-login:${email || 'unknown'}`).digest('hex')
  const passwordResetCodeHash = (userId: string, code: string) =>
    createHmac('sha256', masterKey).update(`password-reset:${userId}:${code}`).digest('hex')
  const deleteBrowserSessions = async (c: Context<AppEnv>) => {
    for (const name of new Set([sessionCookieName, LEGACY_SESSION_COOKIE])) {
      const token = getCookie(c, name)
      if (token) await store.deleteSession(sha256Hex(token))
    }
  }
  const issueSession = async (c: Context<AppEnv>, userId: string) => {
    const token = generateSessionToken()
    const tokenHash = sha256Hex(token)
    const createdAtIso = new Date(nowMs()).toISOString()
    const expiresAtIso = new Date(nowMs() + SESSION_TTL_MS).toISOString()
    await store.createSession({
      tokenHash, userId, createdAtIso, expiresAtIso,
      deviceLabel: sessionDeviceLabel(c.req.header('user-agent') ?? ''),
    })
    setCookie(c, sessionCookieName, token, {
      httpOnly: true,
      sameSite: 'Lax',
      secure: secureCookies,
      path: '/',
      maxAge: Math.floor(SESSION_TTL_MS / 1000),
    })
  }
  const logLogin = (c: Context<AppEnv>, outcome: 'success' | 'failure', userRef?: string) => {
    logger.info({
      component: 'auth',
      operation: 'login',
      requestId: c.get('requestId'),
      outcome,
      ...(userRef ? { meta: { userRef } } : {}),
    })
  }
  const verifyUserMfa = async (
    user: NonNullable<Awaited<ReturnType<DriftHealStore['findUserById']>>>,
    value: string,
    allowRecoveryCode: boolean,
  ): Promise<boolean> => {
    if (!user.totpEnabledAtIso || !user.totpSecretEncrypted) return false
    if (/^\d{6}$/.test(value)) {
      try {
        const secret = decryptSecretWithKeyRing(user.totpSecretEncrypted, masterKey, previousMasterKeys)
        const counter = matchTotpCounter(secret, value, nowMs())
        return counter !== null && await store.consumeTotpCounter(user.id, counter, new Date(nowMs()).toISOString())
      } catch {
        return false
      }
    }
    if (!allowRecoveryCode) return false
    const recoveryCode = normalizeRecoveryCode(value)
    if (!recoveryCode) return false
    return store.consumeTotpRecoveryCode(
      user.id, sha256Hex(`${user.id}:recovery:${recoveryCode}`), new Date(nowMs()).toISOString(),
    )
  }
  const authRateLimit = createRateLimiter({
    windowMs: 60_000,
    maxRequests: config.authRateLimitMax ?? 20,
    nowMs,
  })
  const mfaRateLimit = createRateLimiter({ windowMs: 15 * 60_000, maxRequests: 10, nowMs })
  const verifySensitiveAction = async (
    userId: string,
    currentPassword: string,
    mfaCode: string,
    action: string,
  ) => {
    const user = await store.findUserById(userId)
    if (!user || user.erasedAtIso || !user.passwordHash) {
      return { ok: false as const, error: 'unauthorized', status: 401 as const }
    }
    if (!currentPassword || currentPassword.length > 256 || !(await verifyPassword(currentPassword, user.passwordHash))) {
      return { ok: false as const, error: 'invalid_current_password', status: 401 as const }
    }
    const limit = mfaRateLimit(action, user.id)
    if (!limit.allowed) {
      return { ok: false as const, error: 'rate_limited', status: 429 as const, retryAfterSec: limit.retryAfterSec }
    }
    if (!mfaCode) return { ok: false as const, error: 'mfa_required', status: 401 as const }
    if (!user.totpEnabledAtIso || !await verifyUserMfa(user, mfaCode, true)) {
      return { ok: false as const, error: 'invalid_mfa_code', status: 401 as const }
    }
    return { ok: true as const, user }
  }
  const mfaSetupRateLimit = createRateLimiter({ windowMs: 15 * 60_000, maxRequests: 10, nowMs })
  const passwordResetRequestLimit = createRateLimiter({
    windowMs: 15 * 60_000,
    maxRequests: 3,
    nowMs,
  })
  const authenticatedWebhookRateLimit = createRateLimiter({
    windowMs: 60_000,
    maxRequests: config.webhookRateLimitMax ?? 120,
    nowMs,
  })
  const webhookAuthFailureRateLimit = createRateLimiter({
    windowMs: 60_000,
    maxRequests: config.webhookAuthFailureRateLimitMax ?? 60,
    nowMs,
  })
  const replayBatchRateLimit = createRateLimiter({ windowMs: 60_000, maxRequests: 5, nowMs })
  const replayEventsRateLimit = createRateLimiter({ windowMs: 60_000, maxRequests: 100, nowMs })
  const telegramRateLimit = createRateLimiter({
    windowMs: 60_000,
    maxRequests: 60,
    nowMs,
  })
  const cspReportRateLimit = createRateLimiter({
    windowMs: 60_000,
    maxRequests: 30,
    nowMs,
  })
  // Read from the right side of X-Forwarded-For using trustedProxyHops so spoofed
  // client-supplied leftmost entries cannot bypass IP rate limits.
  const clientKeyOf = (headers: Headers, remoteAddress?: string): string => {
    if (!trustProxy) return remoteAddress?.trim() || 'direct'
    const forwarded = headers.get('x-forwarded-for')
    if (forwarded) {
      const parts = forwarded
        .split(',')
        .map((entry) => entry.trim())
        .filter(Boolean)
      if (parts.length > 0) {
        return parts[Math.max(0, parts.length - trustedProxyHops)]
      }
    }
    return headers.get('x-real-ip')?.trim() || remoteAddress?.trim() || 'direct'
  }
  const app = new Hono<AppEnv>()

  app.use('*', requestId())
  app.use('*', async (c, next) => {
    const supportedMethods = new Set(['GET', 'HEAD', 'POST', 'PATCH', 'DELETE', 'OPTIONS'])
    if (!supportedMethods.has(c.req.method.toUpperCase())) {
      c.header('Allow', 'GET, HEAD, POST, PATCH, DELETE, OPTIONS')
      return c.body(null, 405)
    }
    await next()
    return
  })
  app.use(
    '*',
    secureHeaders({
      strictTransportSecurity: secureCookies ? 'max-age=31536000; includeSubDomains' : false,
      crossOriginResourcePolicy: false,
      contentSecurityPolicy: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", 'https://challenges.cloudflare.com'],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:'],
        connectSrc: ["'self'", 'https://challenges.cloudflare.com'],
        frameSrc: ['https://challenges.cloudflare.com'],
        fontSrc: ["'self'"],
        objectSrc: ["'none'"],
        baseUri: ["'none'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
        workerSrc: ["'self'"],
        manifestSrc: ["'self'"],
        reportUri: '/csp-report',
      },
      xFrameOptions: 'DENY',
      referrerPolicy: 'no-referrer',
      xContentTypeOptions: 'nosniff',
      crossOriginOpenerPolicy: 'same-origin',
    }),
  )
  app.use('*', async (c, next) => {
    await next()
    // Keep all app responses same-origin except the public logo that is embedded
    // by transactional email clients from outside this site's origin.
    c.header('Cross-Origin-Resource-Policy', c.req.path === '/logo.png' ? 'cross-origin' : 'same-origin')
  })
  app.use('*', timeout(15_000))
  app.use('/api/*', async (c, next) => {
    await next()
    c.header('Cache-Control', 'no-store')
  })

  app.onError((err, c) => {
    if (err instanceof HTTPException) {
      return err.getResponse()
    }
    logger.error({
      component: 'http',
      operation: 'request',
      requestId: c.get('requestId'),
      outcome: 'error',
      errorCode: sanitizeErrorCode(err),
    })
    return c.json({ status: 'error', reason: 'internal_error' }, 500)
  })

  app.get('/health', (c) => c.json({ status: 'ok', version: APP_VERSION }))

  if (config.maintenanceMode) {
    app.all('*', (c) => {
      c.header('Cache-Control', 'no-store')
      c.header('Retry-After', String(MAINTENANCE_RETRY_AFTER_SEC))
      const path = new URL(c.req.url).pathname
      const accept = c.req.header('accept') ?? ''
      if (isJsonMaintenancePath(path, c.req.method, accept)) {
        return c.json(
          {
            status: 'maintenance',
            message: MAINTENANCE_MESSAGE,
            moreInfo: GITHUB_REPO_URL,
          },
          503,
        )
      }
      return c.html(MAINTENANCE_HTML, 503)
    })
    return app
  }

  app.get('/ready', async (c) => {
    if (!config.checkReady) {
      return c.json({ status: 'ready' })
    }
    try {
      const ok = await config.checkReady()
      return ok ? c.json({ status: 'ready' }) : c.json({ status: 'not_ready' }, 503)
    } catch {
      return c.json({ status: 'not_ready' }, 503)
    }
  })

  // CSP reports are untrusted telemetry. Keep the body bounded, rate-limit by
  // client, and log only a normalized directive (never URLs or raw report data).
  app.post(
    '/csp-report',
    bodyLimit({
      maxSize: 8 * 1024,
      onError: (c) => c.body(null, 413),
    }),
    async (c) => {
      const limit = cspReportRateLimit(
        'csp_report',
        clientKeyOf(c.req.raw.headers, c.env?.incoming?.socket?.remoteAddress),
      )
      if (!limit.allowed) return c.body(null, 429)
      try {
        const body = await c.req.json<unknown>()
        const candidate = Array.isArray(body)
          ? (body[0] as { body?: unknown } | undefined)?.body
          : body && typeof body === 'object' && 'csp-report' in body
            ? (body as { 'csp-report'?: unknown })['csp-report']
            : body
        if (candidate && typeof candidate === 'object') {
          const record = candidate as Record<string, unknown>
          const rawDirective = record['effective-directive'] ?? record['violated-directive']
          const directive = typeof rawDirective === 'string' && /^[a-z-]{1,64}$/i.test(rawDirective)
            ? rawDirective.toLowerCase()
            : 'unknown'
          logger.warn({
            component: 'csp',
            operation: 'violation_report',
            requestId: c.get('requestId'),
            outcome: 'observed',
            errorCode: 'csp_violation',
            meta: { directive },
          })
        }
      } catch {
        // Browsers may send malformed or unsupported report formats. Do not
        // reflect the body or turn a telemetry endpoint into an error oracle.
      }
      return c.body(null, 204)
    },
  )

  app.get('/metrics', (c) => {
    if (!config.metricsToken) {
      return c.json({ error: 'metrics_disabled' }, 404)
    }
    const authHeader = c.req.header('authorization') ?? ''
    const expected = `Bearer ${config.metricsToken}`
    if (!safeEqual(authHeader, expected)) {
      return c.json({ error: 'unauthorized' }, 401)
    }
    c.header('content-type', 'text/plain; version=0.0.4; charset=utf-8')
    return c.body(metrics.formatPrometheus())
  })

  // Public webhook ingress: raw bytes are read before any JSON parsing or auth middleware.
  app.post(
    '/w/:endpointId',
    bodyLimit({
      maxSize: DEFAULT_MAX_BODY_BYTES,
      onError: (c) => c.json({ status: 'error', reason: 'payload_too_large' }, 413),
    }),
    async (c) => {
      const endpointId = c.req.param('endpointId')
      const record = await store.findEndpointById(endpointId)
      if (!record || !record.active) {
        return c.json({ status: 'error', reason: 'not_found' }, 404)
      }

      let auth: EndpointAuthConfig
      if (!record.authConfigEncrypted) {
        return c.json({ status: 'error', reason: 'auth_not_configured' }, 500)
      }
      try {
        auth = JSON.parse(
          decryptSecretWithKeyRing(record.authConfigEncrypted, masterKey, previousMasterKeys),
        ) as EndpointAuthConfig
      } catch {
        return c.json({ status: 'error', reason: 'auth_not_configured' }, 500)
      }

      const rawBody = new Uint8Array(await c.req.arrayBuffer())
      const ingestStart = Date.now()
      const result = await ingestWebhook({
        endpoint: {
          id: record.id,
          ownerId: record.ownerId,
          provider: record.provider,
          active: record.active,
          auth,
          maxBodyBytes: record.maxBodyBytes,
        },
        headers: c.req.raw.headers,
        rawBody,
        store,
        nowMs: nowMs(),
        afterAuth: () => authenticatedWebhookRateLimit('webhook', record.id),
        onAuthFailure: () => trustProxy
          ? webhookAuthFailureRateLimit(
              'webhook_auth_failure',
              `${clientKeyOf(c.req.raw.headers, c.env?.incoming?.socket?.remoteAddress)}:${record.id}`,
            )
          : { allowed: true, retryAfterSec: 0 },
      })

      if (result.status === 429) {
        c.header('Retry-After', String(result.retryAfterSec))
        logger.warn({
          component: 'webhook',
          operation: 'rate_limit',
          requestId: c.get('requestId'),
          outcome: 'rejected',
          errorCode: 'rate_limited',
          meta: { provider: record.provider, endpointId: record.id },
        })
        return c.json(result.body, 429)
      }

      if (result.status === 409) {
        metrics.incCounter('driftheal_idempotency_conflicts_total', { provider: record.provider })
        logger.warn({
          component: 'webhook',
          operation: 'idempotency_conflict',
          requestId: c.get('requestId'),
          outcome: 'rejected',
          errorCode: 'idempotency_conflict',
          meta: { provider: record.provider, endpointId: record.id },
        })
      }

      if (result.status === 202 || result.status === 200) {
        metrics.incCounter('driftheal_webhooks_received_total', {
          provider: record.provider,
          outcome: result.body.status,
        })
      } else if (result.status === 401 || result.status === 500) {
        metrics.incCounter('driftheal_auth_failures_total', {
          provider: record.provider,
          error_code: result.body.reason,
        })
      }
      logger.info({
        component: 'webhook',
        operation: 'ingest',
        requestId: c.get('requestId'),
        eventId: 'eventId' in result.body ? result.body.eventId : undefined,
        outcome: result.status === 202 ? 'accepted' : result.status === 200 ? 'duplicate' : 'rejected',
        durationMs: Date.now() - ingestStart,
        errorCode: 'reason' in result.body ? result.body.reason : undefined,
        meta: { provider: record.provider, status: result.status },
      })

      if (result.status === 202) {
        if (config.processImmediately) {
          await processDueEvents({
            store,
            masterKey,
            previousMasterKeys,
            deliver: config.deliver,
            urlPolicy: config.urlPolicy,
            suggestRule: config.suggestRule,
            notifyDrift: config.notifyDrift,
            nowMs,
            metrics,
            logger,
          })
        } else {
          config.onEventAccepted?.()
        }
      }

      return c.json(result.body, result.status)
    },
  )

  // Telegram inline-button callback endpoint (fail-closed secret token + chat ID check).
  app.post(
    '/webhooks/telegram',
    bodyLimit({
      maxSize: 64 * 1024,
      onError: (c) => c.json({ status: 'error', reason: 'payload_too_large' }, 413),
    }),
    async (c) => {
      const limit = telegramRateLimit(
        'telegram',
        clientKeyOf(c.req.raw.headers, c.env?.incoming?.socket?.remoteAddress),
      )
      if (!limit.allowed) {
        c.header('Retry-After', String(limit.retryAfterSec))
        return c.json({ status: 'error', reason: 'rate_limited' }, 429)
      }
      if (!config.telegram) {
        return c.json({ status: 'error', reason: 'telegram_not_configured' }, 500)
      }
      const auth = verifyTelegramSecret(c.req.raw.headers, config.telegram.webhookSecret)
      if (auth === 'not_configured') {
        return c.json({ status: 'error', reason: 'telegram_not_configured' }, 500)
      }
      if (auth === 'invalid') {
        return c.json({ status: 'error', reason: 'invalid_credentials' }, 401)
      }
      const body = await readJsonBody(c)
      const parsed = parseTelegramCallback(body, config.telegram.chatId)
      if (!parsed) {
        return c.json({ status: 'ignored' }, 200)
      }
      const rule = await store.findHealingRuleById(parsed.ruleId)
      const localeOwnerId = rule?.ownerId ?? config.telegram.ownerId
      const callbackLocale = localeOwnerId
        ? (await store.findUserById(localeOwnerId))?.locale ?? 'en'
        : 'en'
      if (!rule || (config.telegram.ownerId && rule.ownerId !== config.telegram.ownerId)) {
        await answerTelegramCallback(
          config.telegram,
          parsed.callbackQueryId,
          translate('telegram.rule_not_found', {}, callbackLocale),
        )
        return c.json({ status: 'not_found' }, 200)
      }
      if (rule.status !== 'proposed') {
        await answerTelegramCallback(
          config.telegram,
          parsed.callbackQueryId,
          translate('telegram.rule_already_decided', {}, callbackLocale),
        )
        return c.json({ status: 'already_decided', ruleStatus: rule.status }, 200)
      }
      const nextStatus = parsed.action === 'approve' ? 'approved' : 'rejected'
      const approvedBy = nextStatus === 'approved' ? rule.ownerId : null
      const updatedRule = await store.setHealingRuleStatus(rule.id, rule.ownerId, nextStatus, approvedBy)
      if (!updatedRule) {
        await answerTelegramCallback(
          config.telegram,
          parsed.callbackQueryId,
          translate('telegram.rule_already_decided', {}, callbackLocale),
        )
        return c.json({ status: 'already_decided' }, 200)
      }
      let requeuedEvents = 0
      if (nextStatus === 'approved') {
        requeuedEvents = await store.requeueDriftedEventsForRule(
          rule.endpointId,
          rule.ownerId,
          rule.schemaFingerprint,
          new Date(nowMs()).toISOString(),
        )
        if (requeuedEvents > 0) {
          if (config.processImmediately) {
            await processDueEvents({
              store,
              masterKey,
              previousMasterKeys,
              deliver: config.deliver,
              urlPolicy: config.urlPolicy,
              suggestRule: config.suggestRule,
              notifyDrift: config.notifyDrift,
              nowMs,
              metrics,
              logger,
            })
          } else {
            config.onEventAccepted?.()
          }
        }
      }
      await store.recordAudit({
        userRef: sha256Hex(rule.ownerId),
        action: nextStatus === 'approved' ? 'rule.approved_telegram' : 'rule.rejected_telegram',
        resourceType: 'healing_rule',
        resourceId: rule.id,
      })
      await answerTelegramCallback(
        config.telegram,
        parsed.callbackQueryId,
        nextStatus === 'approved'
          ? requeuedEvents > 0
            ? translatePlural('telegram.rule_approved_requeued', requeuedEvents, {}, callbackLocale)
            : translate('telegram.rule_approved', {}, callbackLocale)
          : translate('telegram.rule_rejected', {}, callbackLocale),
      )
      return c.json({ status: nextStatus, ruleId: rule.id, requeuedEvents }, 200)
    },
  )

  const api = new Hono<AppEnv>()
  api.use('*', async (c, next) => {
    await next()
    if (getCookie(c, LEGACY_SESSION_COOKIE)) clearLegacySessionCookie(c)
    c.header('Cache-Control', 'no-store')
  })
  api.use('*', async (c, next) => {
    await next()
    if ([400, 401, 403, 409, 413, 429].includes(c.res.status)) {
      logger.warn({
        component: 'security', operation: 'request_rejected', requestId: c.get('requestId'),
        outcome: 'rejected', errorCode: `http_${c.res.status}`,
        meta: { method: c.req.method, status: c.res.status },
      })
    }
  })
  api.use(
    '*',
    bodyLimit({
      maxSize: DEFAULT_MAX_BODY_BYTES,
      onError: (c) => c.json({ error: 'payload_too_large' }, 413),
    }),
  )
  api.use('*', async (c, next) => {
    const method = c.req.method.toUpperCase()
    if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
      const fetchSite = c.req.header('sec-fetch-site')
      if (fetchSite === 'cross-site') {
        return c.json({ error: 'csrf_blocked' }, 403)
      }
      const origin = c.req.header('origin')
      if (origin) {
        try {
          if (new URL(origin).host !== new URL(c.req.url).host) {
            return c.json({ error: 'csrf_blocked' }, 403)
          }
        } catch {
          return c.json({ error: 'csrf_blocked' }, 403)
        }
      }
    }
    await next()
    return
  })

  api.use('/auth/*', async (c, next) => {
    const method = c.req.method.toUpperCase()
    if (method === 'POST') {
      const limit = authRateLimit(
        'auth',
        clientKeyOf(c.req.raw.headers, c.env?.incoming?.socket?.remoteAddress),
      )
      if (!limit.allowed) {
        c.header('Retry-After', String(limit.retryAfterSec))
        return c.json({ error: 'rate_limited' }, 429)
      }
    }
    await next()
    return
  })

  api.get('/config', (c) =>
    c.json({
      appVersion: APP_VERSION,
      turnstileSiteKey: config.turnstile?.siteKey ?? null,
      passwordResetEnabled: Boolean(config.sendPasswordResetEmail),
      supportEmail: normalizeSupportEmail(config.supportEmail),
    }),
  )

  const checkTurnstile = async (
    body: Record<string, unknown> | null,
    headers: Headers,
    remoteAddress?: string,
  ): Promise<boolean> => {
    if (!config.turnstile) return true
    const token = typeof body?.turnstileToken === 'string' ? body.turnstileToken : ''
    return verifyTurnstileToken(config.turnstile, token, clientKeyOf(headers, remoteAddress))
  }

  api.post('/auth/register', async (c) => {
    const body = await readJsonBody(c)
    if (!(await checkTurnstile(body, c.req.raw.headers, c.env?.incoming?.socket?.remoteAddress))) {
      return c.json({ error: 'captcha_failed' }, 403)
    }
    const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : ''
    const name = typeof body?.name === 'string' ? body.name.trim() : ''
    const password = typeof body?.password === 'string' ? body.password : ''
    const confirmPassword = typeof body?.confirmPassword === 'string' ? body.confirmPassword : ''
    const locale = isLocale(body?.locale) ? body.locale : 'en'
    if (!email.includes('@') || !name || password.length < 8 || password.length > 256) {
      return c.json({ error: 'invalid_registration' }, 400)
    }
    if (password !== confirmPassword) {
      return c.json({ error: 'passwords_do_not_match' }, 400)
    }
    if (isCommonPassword(password)) {
      return c.json({ error: 'common_password' }, 400)
    }
    // Hash before checking email so existing and new valid registration requests
    // both pay the password-hash cost and receive the same public response.
    const passwordHash = await hashPassword(password)
    const existing = await store.findUserByEmail(email)
    if (existing) {
      return c.json({ status: 'accepted' }, 202)
    }
    let user
    try {
      user = await store.createUser({ email, name, passwordHash, locale })
    } catch (err) {
      if (err instanceof Error && err.message === 'email_already_exists') {
        return c.json({ status: 'accepted' }, 202)
      }
      throw err
    }
    logger.info({
      component: 'auth', operation: 'register', requestId: c.get('requestId'),
      outcome: 'accepted', meta: { userRef: sha256Hex(user.id) },
    })
    return c.json({ status: 'accepted' }, 202)
  })

  api.post('/auth/login', async (c) => {
    const body = await readJsonBody(c)
    if (!(await checkTurnstile(body, c.req.raw.headers, c.env?.incoming?.socket?.remoteAddress))) {
      logLogin(c, 'failure')
      return c.json({ error: 'captcha_failed' }, 403)
    }
    const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : ''
    const password = typeof body?.password === 'string' ? body.password : ''
    if (!email || !password || password.length > 256) {
      logLogin(c, 'failure', sha256Hex(email || 'unknown'))
      return c.json({ error: 'invalid_credentials' }, 401)
    }
    const user = await store.findUserByEmail(email)
    const storedPasswordHash = user?.passwordHash ?? await dummyPasswordHash
    const passwordMatches = await verifyPassword(password, storedPasswordHash)
    if (!user || !user.passwordHash || !passwordMatches) {
      logLogin(c, 'failure', user ? sha256Hex(user.id) : loginUserRef(email))
      return c.json({ error: 'invalid_credentials' }, 401)
    }
    if (user.totpEnabledAtIso) {
      const mfaLimit = mfaRateLimit('totp_login', user.id)
      if (!mfaLimit.allowed) {
        c.header('Retry-After', String(mfaLimit.retryAfterSec))
        return c.json({ error: 'rate_limited' }, 429)
      }
      const mfaCode = typeof body?.mfaCode === 'string' ? body.mfaCode.trim() : ''
      if (!mfaCode) {
        logLogin(c, 'failure', sha256Hex(user.id))
        return c.json({ error: 'mfa_required' }, 401)
      }
      let mfaValid = false
      if (/^\d{6}$/.test(mfaCode) && user.totpSecretEncrypted) {
        try {
          const secret = decryptSecretWithKeyRing(user.totpSecretEncrypted, masterKey, previousMasterKeys)
          const counter = matchTotpCounter(secret, mfaCode, nowMs())
          mfaValid = counter !== null && await store.consumeTotpCounter(user.id, counter, new Date(nowMs()).toISOString())
        } catch {
          mfaValid = false
        }
      } else {
        const recoveryCode = normalizeRecoveryCode(mfaCode)
        if (recoveryCode) {
          mfaValid = await store.consumeTotpRecoveryCode(
            user.id, sha256Hex(`${user.id}:recovery:${recoveryCode}`), new Date(nowMs()).toISOString(),
          )
        }
      }
      if (!mfaValid) {
        logLogin(c, 'failure', sha256Hex(user.id))
        return c.json({ error: 'invalid_mfa_code' }, 401)
      }
    }
    await deleteBrowserSessions(c)
    await issueSession(c, user.id)
    logLogin(c, 'success', sha256Hex(user.id))
    return c.json({ user: { id: user.id, name: user.name, email: user.email, failOpenEnabled: user.failOpenEnabled, locale: user.locale, mfaEnabled: Boolean(user.totpEnabledAtIso) } })
  })

  api.post('/auth/forgot-password', async (c) => {
    if (!config.sendPasswordResetEmail) {
      return c.json({ error: 'email_not_configured' }, 503)
    }
    const body = await readJsonBody(c)
    if (!(await checkTurnstile(body, c.req.raw.headers, c.env?.incoming?.socket?.remoteAddress))) {
      return c.json({ error: 'captcha_failed' }, 403)
    }
    const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : ''
    if (!email.includes('@')) {
      return c.json({ error: 'invalid_email' }, 400)
    }
    const limit = passwordResetRequestLimit(
      'password_reset',
      clientKeyOf(c.req.raw.headers, c.env?.incoming?.socket?.remoteAddress),
    )
    if (!limit.allowed) {
      c.header('Retry-After', String(limit.retryAfterSec))
      return c.json({ error: 'rate_limited' }, 429)
    }

    try {
      const user = await store.findUserByEmail(email)
      if (user && !user.erasedAtIso && user.email) {
        const code = randomInt(0, 1_000_000).toString().padStart(6, '0')
        const expiresAtIso = new Date(nowMs() + RESET_CODE_TTL_MS).toISOString()
        await store.createPasswordResetCode({
          userId: user.id,
          codeHash: passwordResetCodeHash(user.id, code),
          expiresAtIso,
        })
        void Promise.resolve()
          .then(() => config.sendPasswordResetEmail?.({
            toEmail: user.email!,
            code,
            expiresMinutes: Math.floor(RESET_CODE_TTL_MS / 60_000),
          }))
          .then((sent) => {
            if (sent === false) {
              logger.warn({
                component: 'auth', operation: 'password_reset_email',
                outcome: 'failure', errorCode: 'email_send_failed',
              })
            }
          })
          .catch((err: unknown) => {
            logger.warn({
              component: 'auth',
              operation: 'password_reset_email',
              outcome: 'error',
              errorCode: sanitizeErrorCode(err),
            })
          })
      }
    } catch (err) {
      logger.warn({
        component: 'auth',
        operation: 'password_reset_request',
        outcome: 'error',
        errorCode: sanitizeErrorCode(err),
      })
    }
    // Always return 200 ok so callers cannot enumerate registered email addresses.
    logger.info({ component: 'auth', operation: 'password_reset_request', requestId: c.get('requestId'), outcome: 'accepted' })
    return c.json({ status: 'ok' })
  })

  api.post('/auth/reset-password', async (c) => {
    const body = await readJsonBody(c)
    const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : ''
    const code = typeof body?.code === 'string' ? body.code.trim() : ''
    const password = typeof body?.password === 'string' ? body.password : ''
    const confirmPassword = typeof body?.confirmPassword === 'string' ? body.confirmPassword : ''

    if (!email.includes('@') || !RESET_CODE_RE.test(code)) {
      return c.json({ error: 'invalid_or_expired_code' }, 400)
    }
    if (password.length < 8 || password.length > 256) {
      return c.json({ error: 'invalid_password' }, 400)
    }
    if (isCommonPassword(password)) {
      return c.json({ error: 'common_password' }, 400)
    }
    if (password !== confirmPassword) {
      return c.json({ error: 'passwords_do_not_match' }, 400)
    }

    const user = await store.findUserByEmail(email)
    if (!user || user.erasedAtIso) {
      return c.json({ error: 'invalid_or_expired_code' }, 400)
    }
    const nowIso = new Date(nowMs()).toISOString()
    const expectedHash = passwordResetCodeHash(user.id, code)
    // Atomically verify, increment attempts, and mark used so parallel requests cannot bypass max attempts.
    const outcome = await store.consumePasswordResetAttempt(
      user.id,
      expectedHash,
      nowIso,
      RESET_CODE_MAX_ATTEMPTS,
    )
    if (outcome !== 'ok') {
      return c.json({ error: 'invalid_or_expired_code' }, 400)
    }

    const passwordHash = await hashPassword(password)
    await store.updateUserPasswordAndRevokeSessions(user.id, passwordHash)
    await store.recordAudit({
      userRef: sha256Hex(user.id),
      action: 'password.reset',
      resourceType: 'user',
      resourceId: sha256Hex(user.id),
    })
    logger.info({
      component: 'auth', operation: 'password_reset', requestId: c.get('requestId'),
      outcome: 'success', meta: { userRef: sha256Hex(user.id) },
    })
    return c.json({ status: 'ok' })
  })

  api.post('/auth/logout', async (c) => {
    await deleteBrowserSessions(c)
    deleteCookie(c, sessionCookieName, { path: '/', secure: secureCookies, sameSite: 'Lax' })
    logger.info({ component: 'auth', operation: 'logout', requestId: c.get('requestId'), outcome: 'success' })
    return c.json({ status: 'ok' })
  })

  // Authenticated tenant-scoped routes
  api.use('*', async (c, next) => {
    const authorization = c.req.header('authorization') ?? ''
    const bearer = /^Bearer (dhp_[A-Za-z0-9_-]{40,60})$/.exec(authorization)?.[1]
    if (authorization.startsWith('Bearer dhp_')) {
      if (!bearer) return c.json({ error: 'unauthorized' }, 401)
      const apiToken = await store.findApiToken(sha256Hex(bearer), new Date(nowMs()).toISOString())
      if (!apiToken) return c.json({ error: 'unauthorized' }, 401)
      const user = await store.findUserById(apiToken.ownerId)
      if (!user || user.erasedAtIso) return c.json({ error: 'unauthorized' }, 401)
      c.set('userId', user.id)
      c.set('sessionTokenHash', '')
      c.set('authKind', 'api_token')
      c.set('apiTokenScopes', apiToken.scopes)
      c.set('mfaEnabled', Boolean(user.totpEnabledAtIso))
      c.set('sessionId', '')
      const path = c.req.path.replace(/^\/api/, '')
      const method = c.req.method.toUpperCase()
      let requiredScope: ApiTokenScope | null = null
      if (path === '/endpoints' || /^\/endpoints\//.test(path)) {
        requiredScope = method === 'GET' ? 'endpoints:read' : 'endpoints:write'
      } else if (path === '/events' || /^\/events\/[^/]+(?:\/attempts)?$/.test(path)) {
        requiredScope = method === 'GET' ? 'events:read' : 'events:replay'
      } else if (path === '/events/replay-batch' || /^\/events\/[^/]+\/replay$/.test(path)) {
        requiredScope = 'events:replay'
      } else if (path === '/rules' || /^\/rules\//.test(path)) {
        requiredScope = method === 'GET' ? 'rules:read' : 'rules:write'
      } else if (path === '/auth/me') {
        requiredScope = null
      } else {
        return c.json({ error: 'insufficient_scope' }, 403)
      }
      if (requiredScope && !apiToken.scopes.includes(requiredScope)) {
        return c.json({ error: 'insufficient_scope', requiredScope }, 403)
      }
      await next()
      return
    }
    const token = getCookie(c, sessionCookieName)
    if (!token) return c.json({ error: 'unauthorized' }, 401)
    const tokenHash = sha256Hex(token)
    const session = await store.findSession(tokenHash, new Date(nowMs()).toISOString())
    if (!session) return c.json({ error: 'unauthorized' }, 401)
    const user = await store.findUserById(session.userId)
    if (!user || user.erasedAtIso) return c.json({ error: 'unauthorized' }, 401)
    c.set('userId', user.id)
    c.set('sessionTokenHash', tokenHash)
    c.set('authKind', 'session')
    c.set('apiTokenScopes', [...API_TOKEN_SCOPES])
    c.set('mfaEnabled', Boolean(user.totpEnabledAtIso))
    c.set('sessionId', session.id)
    const path = c.req.path.replace(/^\/api/, '')
    if (config.requireTotpMfa && !user.totpEnabledAtIso && ![
      '/auth/me', '/auth/logout', '/auth/mfa/totp/setup', '/auth/mfa/totp/enable',
    ].includes(path)) {
      c.header('Cache-Control', 'no-store')
      return c.json({ error: 'mfa_setup_required' }, 403)
    }
    await next()
    return
  })

  api.post('/auth/tokens', async (c) => {
    if (c.var.authKind !== 'session') return c.json({ error: 'session_auth_required' }, 403)
    const body = await readJsonBody(c)
    const currentPassword = typeof body?.currentPassword === 'string' ? body.currentPassword : ''
    const mfaCode = typeof body?.mfaCode === 'string' ? body.mfaCode.trim() : ''
    const rawScopes = body?.scopes
    if (!Array.isArray(rawScopes) || rawScopes.length < 1 || rawScopes.length > API_TOKEN_SCOPES.length ||
      rawScopes.some((scope: unknown) => typeof scope !== 'string' || !API_TOKEN_SCOPES.includes(scope as ApiTokenScope)) ||
      new Set(rawScopes).size !== rawScopes.length) {
      return c.json({ error: 'invalid_scopes' }, 400)
    }
    const requestedDays = body?.expiresInDays === undefined ? 90 : body.expiresInDays
    if (typeof requestedDays !== 'number' || !Number.isInteger(requestedDays) || requestedDays < 1 || requestedDays > 365) {
      return c.json({ error: 'invalid_expiry' }, 400)
    }
    const stepUp = await verifySensitiveAction(c.var.userId, currentPassword, mfaCode, 'api_token_create')
    if (!stepUp.ok) {
      if ('retryAfterSec' in stepUp) c.header('Retry-After', String(stepUp.retryAfterSec))
      return c.json({ error: stepUp.error }, stepUp.status)
    }
    const secret = `dhp_${randomBytes(32).toString('base64url')}`
    const record = await store.createApiToken({
      ownerId: c.var.userId,
      tokenHash: sha256Hex(secret),
      prefix: secret.slice(0, 12),
      scopes: rawScopes as ApiTokenScope[],
      expiresAtIso: new Date(nowMs() + requestedDays * 86_400_000).toISOString(),
    })
    await store.recordAudit({
      userRef: sha256Hex(c.var.userId), action: 'api_token.created',
      resourceType: 'api_token', resourceId: record.id,
      metadata: { prefix: record.prefix, scopes: record.scopes, expiresAtIso: record.expiresAtIso },
    })
    c.header('Cache-Control', 'no-store')
    return c.json({
      token: secret,
      apiToken: {
        id: record.id, prefix: record.prefix, scopes: record.scopes,
        createdAtIso: record.createdAtIso, expiresAtIso: record.expiresAtIso,
      },
    }, 201)
  })

  api.get('/auth/tokens', async (c) => {
    if (c.var.authKind !== 'session') return c.json({ error: 'session_auth_required' }, 403)
    const apiTokens = await store.listApiTokensByOwner(c.var.userId)
    return c.json({ apiTokens: apiTokens.map((token) => ({
      id: token.id, prefix: token.prefix, scopes: token.scopes,
      createdAtIso: token.createdAtIso, expiresAtIso: token.expiresAtIso,
      lastUsedAtIso: token.lastUsedAtIso, revokedAtIso: token.revokedAtIso,
    })) })
  })

  api.delete('/auth/tokens/:id', async (c) => {
    if (c.var.authKind !== 'session') return c.json({ error: 'session_auth_required' }, 403)
    const tokenId = c.req.param('id')
    const revoked = await store.revokeApiToken(tokenId, c.var.userId, new Date(nowMs()).toISOString())
    if (!revoked) return c.json({ error: 'not_found' }, 404)
    await store.recordAudit({
      userRef: sha256Hex(c.var.userId), action: 'api_token.revoked',
      resourceType: 'api_token', resourceId: tokenId,
    })
    return c.json({ status: 'revoked' })
  })

  api.post('/auth/mfa/totp/setup', async (c) => {
    if (c.var.authKind !== 'session') return c.json({ error: 'session_auth_required' }, 403)
    const limit = mfaSetupRateLimit('totp_setup', c.var.userId)
    if (!limit.allowed) {
      c.header('Retry-After', String(limit.retryAfterSec))
      return c.json({ error: 'rate_limited' }, 429)
    }
    const body = await readJsonBody(c)
    const currentPassword = typeof body?.currentPassword === 'string' ? body.currentPassword : ''
    const user = await store.findUserById(c.var.userId)
    if (!user || user.erasedAtIso) return c.json({ error: 'unauthorized' }, 401)
    if (!user.passwordHash || !currentPassword || currentPassword.length > 256 ||
        !(await verifyPassword(currentPassword, user.passwordHash))) {
      return c.json({ error: 'invalid_current_password' }, 401)
    }
    if (user.totpEnabledAtIso) return c.json({ error: 'mfa_already_enabled' }, 409)
    const secret = generateTotpSecret()
    const encryptedSecret = encryptSecret(secret, masterKey)
    if (!await store.setPendingTotpSecret(user.id, encryptedSecret)) {
      return c.json({ error: 'mfa_setup_unavailable' }, 409)
    }
    c.header('Cache-Control', 'no-store')
    return c.json({ secret, otpauthUri: createTotpUri(secret, user.email ?? user.id) })
  })

  api.post('/auth/mfa/totp/enable', async (c) => {
    if (c.var.authKind !== 'session') return c.json({ error: 'session_auth_required' }, 403)
    const body = await readJsonBody(c)
    const currentPassword = typeof body?.currentPassword === 'string' ? body.currentPassword : ''
    const code = typeof body?.code === 'string' ? body.code.trim() : ''
    const user = await store.findUserById(c.var.userId)
    if (!user || user.erasedAtIso || !user.passwordHash || user.totpEnabledAtIso) {
      return c.json({ error: user?.totpEnabledAtIso ? 'mfa_already_enabled' : 'unauthorized' }, user?.totpEnabledAtIso ? 409 : 401)
    }
    if (!currentPassword || currentPassword.length > 256 || !(await verifyPassword(currentPassword, user.passwordHash))) {
      return c.json({ error: 'invalid_current_password' }, 401)
    }
    const limit = mfaRateLimit('totp_enable', user.id)
    if (!limit.allowed) {
      c.header('Retry-After', String(limit.retryAfterSec))
      return c.json({ error: 'rate_limited' }, 429)
    }
    if (!user.totpPendingSecretEncrypted) return c.json({ error: 'mfa_setup_required' }, 409)
    let secret: string
    try {
      secret = decryptSecretWithKeyRing(user.totpPendingSecretEncrypted, masterKey, previousMasterKeys)
    } catch {
      return c.json({ error: 'mfa_setup_unavailable' }, 409)
    }
    const acceptedCounter = matchTotpCounter(secret, code, nowMs())
    if (acceptedCounter === null) return c.json({ error: 'invalid_mfa_code' }, 401)
    const recoveryCodes = createRecoveryCodes()
    const hashes = recoveryCodes.map((value) => sha256Hex(`${user.id}:recovery:${normalizeRecoveryCode(value)}`))
    const enabledAtIso = new Date(nowMs()).toISOString()
    const revokedSessions = await store.enableTotp(
      user.id, user.totpPendingSecretEncrypted, hashes, acceptedCounter, enabledAtIso, c.var.sessionTokenHash,
    )
    if (revokedSessions === null) return c.json({ error: 'mfa_setup_unavailable' }, 409)
    await store.recordAudit({
      userRef: sha256Hex(user.id), action: 'auth.mfa_totp_enabled',
      resourceType: 'user', resourceId: sha256Hex(user.id),
    })
    logger.info({
      component: 'auth', operation: 'mfa_totp_enable', requestId: c.get('requestId'),
      outcome: 'success', meta: { userRef: sha256Hex(user.id), revokedSessions },
    })
    c.header('Cache-Control', 'no-store')
    return c.json({ mfaEnabled: true, recoveryCodes })
  })

  api.post('/auth/mfa/totp/recovery-codes/rotate', async (c) => {
    if (c.var.authKind !== 'session' || !c.var.mfaEnabled) return c.json({ error: 'mfa_required' }, 403)
    const body = await readJsonBody(c)
    const currentPassword = typeof body?.currentPassword === 'string' ? body.currentPassword : ''
    const code = typeof body?.totpCode === 'string' ? body.totpCode.trim() : ''
    const user = await store.findUserById(c.var.userId)
    if (!user || user.erasedAtIso || !user.passwordHash) return c.json({ error: 'unauthorized' }, 401)
    if (!currentPassword || currentPassword.length > 256 || !(await verifyPassword(currentPassword, user.passwordHash))) {
      return c.json({ error: 'invalid_current_password' }, 401)
    }
    const limit = mfaRateLimit('totp_recovery_rotate', user.id)
    if (!limit.allowed) {
      c.header('Retry-After', String(limit.retryAfterSec))
      return c.json({ error: 'rate_limited' }, 429)
    }
    if (!/^\d{6}$/.test(code) || !await verifyUserMfa(user, code, false)) {
      return c.json({ error: 'invalid_mfa_code' }, 401)
    }
    const recoveryCodes = createRecoveryCodes()
    const hashes = recoveryCodes.map((value) => sha256Hex(`${user.id}:recovery:${normalizeRecoveryCode(value)}`))
    const revokedSessions = await store.replaceTotpRecoveryCodes(
      user.id, hashes, new Date(nowMs()).toISOString(), c.var.sessionTokenHash,
    )
    if (revokedSessions === null) {
      return c.json({ error: 'mfa_setup_unavailable' }, 409)
    }
    await store.recordAudit({
      userRef: sha256Hex(user.id), action: 'auth.mfa_recovery_codes_rotated',
      resourceType: 'user', resourceId: sha256Hex(user.id),
      metadata: { revokedSessions },
    })
    c.header('Cache-Control', 'no-store')
    return c.json({ recoveryCodes })
  })

  api.get('/auth/sessions', async (c) => {
    const sessions = await store.listSessionsByUser(c.var.userId, new Date(nowMs()).toISOString())
    return c.json({ sessions: sessions.map((session) => ({
      id: session.id, createdAtIso: session.createdAtIso, lastSeenAtIso: session.lastSeenAtIso,
      deviceLabel: session.deviceLabel, absoluteExpiryIso: session.expiresAtIso,
      current: session.id === c.var.sessionId,
    })) })
  })

  api.delete('/auth/sessions/:id', async (c) => {
    const body = await readJsonBody(c)
    const currentPassword = typeof body?.currentPassword === 'string' ? body.currentPassword : ''
    const mfaCode = typeof body?.mfaCode === 'string' ? body.mfaCode.trim() : ''
    const user = await store.findUserById(c.var.userId)
    if (!user || user.erasedAtIso || !user.passwordHash) return c.json({ error: 'unauthorized' }, 401)
    if (!currentPassword || currentPassword.length > 256 || !(await verifyPassword(currentPassword, user.passwordHash))) {
      return c.json({ error: 'invalid_current_password' }, 401)
    }
    const limit = mfaRateLimit('session_revoke', user.id)
    if (!limit.allowed) {
      c.header('Retry-After', String(limit.retryAfterSec))
      return c.json({ error: 'rate_limited' }, 429)
    }
    if (user.totpEnabledAtIso && !await verifyUserMfa(user, mfaCode, true)) {
      return c.json({ error: mfaCode ? 'invalid_mfa_code' : 'mfa_required' }, 401)
    }
    if (c.req.param('id') === c.var.sessionId) return c.json({ error: 'current_session' }, 409)
    const revoked = await store.deleteSessionById(c.req.param('id'), c.var.userId)
    if (!revoked) return c.json({ error: 'not_found' }, 404)
    await store.recordAudit({
      userRef: sha256Hex(user.id), action: 'auth.session_revoked',
      resourceType: 'session', resourceId: c.req.param('id'),
    })
    return c.json({ status: 'revoked' })
  })

  api.post('/auth/sessions/revoke-others', async (c) => {
    const body = await readJsonBody(c)
    const currentPassword = typeof body?.currentPassword === 'string' ? body.currentPassword : ''
    const mfaCode = typeof body?.mfaCode === 'string' ? body.mfaCode.trim() : ''
    const user = await store.findUserById(c.var.userId)
    if (!user || user.erasedAtIso || !user.passwordHash) return c.json({ error: 'unauthorized' }, 401)
    if (!currentPassword || currentPassword.length > 256 || !(await verifyPassword(currentPassword, user.passwordHash))) {
      return c.json({ error: 'invalid_current_password' }, 401)
    }
    const limit = mfaRateLimit('sessions_revoke_others', user.id)
    if (!limit.allowed) {
      c.header('Retry-After', String(limit.retryAfterSec))
      return c.json({ error: 'rate_limited' }, 429)
    }
    if (user.totpEnabledAtIso && !await verifyUserMfa(user, mfaCode, true)) {
      return c.json({ error: mfaCode ? 'invalid_mfa_code' : 'mfa_required' }, 401)
    }
    const revokedCount = await store.deleteOtherSessions(user.id, c.var.sessionTokenHash)
    await store.recordAudit({
      userRef: sha256Hex(user.id), action: 'auth.other_sessions_revoked',
      resourceType: 'user', resourceId: sha256Hex(user.id), metadata: { revokedCount },
    })
    return c.json({ revokedCount })
  })

  api.post('/auth/change-password', async (c) => {
    const body = await readJsonBody(c)
    const currentPassword = typeof body?.currentPassword === 'string' ? body.currentPassword : ''
    const password = typeof body?.password === 'string' ? body.password : ''
    const confirmPassword = typeof body?.confirmPassword === 'string' ? body.confirmPassword : ''
    if (password.length < 8 || password.length > 256) {
      return c.json({ error: 'invalid_password' }, 400)
    }
    if (isCommonPassword(password)) {
      return c.json({ error: 'common_password' }, 400)
    }
    if (password !== confirmPassword) {
      return c.json({ error: 'passwords_do_not_match' }, 400)
    }

    const user = await store.findUserById(c.var.userId)
    if (!currentPassword || currentPassword.length > 256 || !user?.passwordHash ||
      !(await verifyPassword(currentPassword, user.passwordHash))) {
      logger.info({
        component: 'auth',
        operation: 'password_change',
        requestId: c.get('requestId'),
        outcome: 'failure',
        meta: { userRef: sha256Hex(c.var.userId) },
      })
      return c.json({ error: 'invalid_current_password' }, 401)
    }

    await store.updateUserPasswordAndRevokeSessions(user.id, await hashPassword(password))
    await issueSession(c, user.id)
    await store.recordAudit({
      userRef: sha256Hex(user.id),
      action: 'password.changed',
      resourceType: 'user',
      resourceId: sha256Hex(user.id),
    })
    logger.info({
      component: 'auth',
      operation: 'password_change',
      requestId: c.get('requestId'),
      outcome: 'success',
      meta: { userRef: sha256Hex(user.id) },
    })
    return c.json({ status: 'ok' })
  })

  api.patch('/settings/fail-open', async (c) => {
    const body = await readJsonBody(c)
    if (typeof body?.enabled !== 'boolean') return c.json({ error: 'invalid_enabled' }, 400)
    const updated = await store.updateUserFailOpenEnabled(c.var.userId, body.enabled)
    if (!updated) return c.json({ error: 'not_found' }, 404)
    await store.recordAudit({
      userRef: sha256Hex(c.var.userId),
      action: 'settings.fail_open_changed',
      resourceType: 'user_settings',
      resourceId: c.var.userId,
      metadata: { enabled: updated.failOpenEnabled },
    })
    return c.json({ failOpenEnabled: updated.failOpenEnabled })
  })

  api.patch('/settings/locale', async (c) => {
    const body = await readJsonBody(c)
    if (!isLocale(body?.locale)) return c.json({ error: 'invalid_locale' }, 400)
    const updated = await store.updateUserLocale(c.var.userId, body.locale)
    if (!updated) return c.json({ error: 'not_found' }, 404)
    await store.recordAudit({
      userRef: sha256Hex(c.var.userId),
      action: 'settings.locale_changed',
      resourceType: 'user_settings',
      resourceId: c.var.userId,
      metadata: { locale: updated.locale },
    })
    return c.json({ user: { id: updated.id, name: updated.name, email: updated.email, failOpenEnabled: updated.failOpenEnabled, locale: updated.locale, mfaEnabled: Boolean(updated.totpEnabledAtIso) } })
  })

  api.get('/auth/me', async (c) => {
    const user = await store.findUserById(c.var.userId)
    if (!user || user.erasedAtIso) return c.json({ error: 'unauthorized' }, 401)
    return c.json({ user: { id: user.id, name: user.name, email: user.email, failOpenEnabled: user.failOpenEnabled, locale: user.locale, mfaEnabled: Boolean(user.totpEnabledAtIso) } })
  })

  api.delete('/privacy/account', async (c) => {
    if (c.var.authKind !== 'session') return c.json({ error: 'session_auth_required' }, 403)
    const body = await readJsonBody(c)
    const currentPassword = typeof body?.currentPassword === 'string' ? body.currentPassword : ''
    const mfaCode = typeof body?.mfaCode === 'string' ? body.mfaCode.trim() : ''
    const stepUp = await verifySensitiveAction(c.var.userId, currentPassword, mfaCode, 'account_erasure')
    if (!stepUp.ok) {
      if ('retryAfterSec' in stepUp) c.header('Retry-After', String(stepUp.retryAfterSec))
      return c.json({ error: stepUp.error }, stepUp.status)
    }
    const userId = c.var.userId
    const erased = await store.eraseUserAccount(
      userId,
      sha256Hex(userId),
      new Date(nowMs()).toISOString(),
    )
    deleteCookie(c, sessionCookieName, { path: '/', secure: secureCookies, sameSite: 'Lax' })
    return erased ? c.json({ status: 'erased' }) : c.json({ error: 'not_found' }, 404)
  })

  api.post('/privacy/purge-expired', async (c) => {
    const count = await store.purgeExpiredEventsForOwner(c.var.userId, new Date(nowMs()).toISOString())
    return c.json({ purgedCount: count })
  })

  api.get('/endpoints', async (c) => {
    const endpoints = await store.listEndpointsByOwner(c.var.userId)
    return c.json({ endpoints: endpoints.map((ep) => sanitizeEndpoint(ep, masterKey, previousMasterKeys)) })
  })

  api.get('/endpoints/:id', async (c) => {
    const endpoint = await store.findEndpointForOwner(c.req.param('id'), c.var.userId)
    return endpoint
      ? c.json({ endpoint: sanitizeEndpoint(endpoint, masterKey, previousMasterKeys) })
      : c.json({ error: 'not_found' }, 404)
  })

  api.post('/endpoints', async (c) => {
    const body = await readJsonBody(c)
    const name = typeof body?.name === 'string' ? body.name.trim() : ''
    const provider = body?.provider as Provider
    const targetKind = body?.targetKind === undefined ? 'http' : body.targetKind
    const targetUrl = targetKind === 'cli_tunnel'
      ? 'tunnel://cli'
      : typeof body?.targetUrl === 'string' ? body.targetUrl.trim() : ''
    const mode = (body?.mode as EndpointMode | undefined) ?? 'safe'
    const driftPolicy = body?.driftPolicy === undefined ? 'hold' : body.driftPolicy
    const auth = parseAuthInput(body?.auth)
    const targetSecret = typeof body?.targetSecret === 'string' && body.targetSecret ? body.targetSecret : null
    const retentionDays =
      typeof body?.retentionDays === 'number' && body.retentionDays >= 1 && body.retentionDays <= 365
        ? Math.floor(body.retentionDays)
        : 30

    if (!name || !VALID_PROVIDERS.has(provider) || !VALID_MODES.has(mode) || !auth ||
        (targetKind !== 'http' && targetKind !== 'cli_tunnel') ||
        (driftPolicy !== 'hold' && driftPolicy !== 'deliver_original') ||
        (provider === 'standard_webhooks') !== (auth.type === 'standard_webhooks')) {
      return c.json({ error: 'invalid_endpoint' }, 400)
    }
    if (targetKind === 'http') {
      const urlCheck = validateTargetUrlSyntax(targetUrl, config.urlPolicy)
      if (!urlCheck.ok) return c.json({ error: urlCheck.reason }, 400)
    }
    let goldenSchema: JsonSchema | null = null
    if (body?.goldenSchema !== undefined && body?.goldenSchema !== null) {
      if (!isValidJsonSchema(body.goldenSchema)) {
        return c.json({ error: 'invalid_golden_schema' }, 400)
      }
      goldenSchema = body.goldenSchema
    }

    let maskPaths: string[] = []
    if (body?.maskPaths !== undefined) {
      const checked = validateMaskPaths(body.maskPaths)
      if (!checked.ok) return c.json({ error: checked.reason }, 400)
      maskPaths = checked.paths
    }

    let endpoint: EndpointRecord
    try {
      endpoint = await store.createEndpoint({
        ownerId: c.var.userId,
        name,
        provider,
        targetKind,
        targetUrl,
        authType: auth.type,
        authConfigEncrypted: encryptSecret(JSON.stringify(auth), masterKey),
        targetSecretEncrypted: targetSecret ? encryptSecret(targetSecret, masterKey) : null,
        mode,
        goldenSchema,
        maskPaths,
        retentionDays,
        maxBodyBytes: DEFAULT_MAX_BODY_BYTES,
        driftPolicy,
      })
    } catch (err) {
      if (err instanceof Error && err.message === 'endpoint_limit_reached') {
        c.header('Retry-After', '3600')
        return c.json({ error: 'endpoint_limit_reached', limit: MAX_ENDPOINTS_PER_OWNER }, 429)
      }
      throw err
    }
    await store.recordAudit({
      userRef: sha256Hex(c.var.userId),
      action: 'endpoint.created',
      resourceType: 'endpoint',
      resourceId: endpoint.id,
    })
    return c.json({ endpoint: sanitizeEndpoint(endpoint, masterKey, previousMasterKeys) }, 201)
  })

  api.patch('/endpoints/:id', async (c) => {
    const body = await readJsonBody(c)
    if (!body) return c.json({ error: 'invalid_json' }, 400)
    const patch: Parameters<DriftHealStore['updateEndpoint']>[2] = {}
    if (typeof body.name === 'string' && body.name.trim()) patch.name = body.name.trim()
    if (typeof body.active === 'boolean') patch.active = body.active
    if (body.mode !== undefined) {
      if (!VALID_MODES.has(body.mode as EndpointMode)) return c.json({ error: 'invalid_mode' }, 400)
      patch.mode = body.mode as EndpointMode
    }
    if (typeof body.targetUrl === 'string') {
      const existingEndpoint = await store.findEndpointForOwner(c.req.param('id'), c.var.userId)
      if (!existingEndpoint) return c.json({ error: 'not_found' }, 404)
      if (existingEndpoint.targetKind !== 'http') return c.json({ error: 'tunnel_target_is_configured_by_cli' }, 400)
      const check = validateTargetUrlSyntax(body.targetUrl.trim(), config.urlPolicy)
      if (!check.ok) return c.json({ error: check.reason }, 400)
      patch.targetUrl = body.targetUrl.trim()
    }
    if (body.targetSecret !== undefined) {
      if (body.targetSecret !== null && typeof body.targetSecret !== 'string') {
        return c.json({ error: 'invalid_target_secret' }, 400)
      }
      if (typeof body.targetSecret === 'string' && body.targetSecret.length > 4096) {
        return c.json({ error: 'invalid_target_secret' }, 400)
      }
      patch.targetSecretEncrypted = typeof body.targetSecret === 'string' && body.targetSecret
        ? encryptSecret(body.targetSecret, masterKey)
        : null
    }
    if (body.retentionDays !== undefined) {
      if (typeof body.retentionDays !== 'number' || !Number.isInteger(body.retentionDays) ||
          body.retentionDays < 1 || body.retentionDays > 365) {
        return c.json({ error: 'invalid_retention_days' }, 400)
      }
      patch.retentionDays = body.retentionDays
    }
    if (body.goldenSchema !== undefined) {
      if (body.goldenSchema === null) {
        patch.goldenSchema = null
      } else if (isValidJsonSchema(body.goldenSchema)) {
        patch.goldenSchema = body.goldenSchema
      } else {
        return c.json({ error: 'invalid_golden_schema' }, 400)
      }
    }
    if (body.maskPaths !== undefined) {
      const checked = validateMaskPaths(body.maskPaths)
      if (!checked.ok) return c.json({ error: checked.reason }, 400)
      patch.maskPaths = checked.paths
    }
    if (body.driftPolicy !== undefined) {
      if (body.driftPolicy !== 'hold' && body.driftPolicy !== 'deliver_original') {
        return c.json({ error: 'invalid_drift_policy' }, 400)
      }
      patch.driftPolicy = body.driftPolicy
    }
    if (body.auth !== undefined) {
      const existingEndpoint = await store.findEndpointForOwner(c.req.param('id'), c.var.userId)
      if (!existingEndpoint) return c.json({ error: 'not_found' }, 404)
      const auth = parseAuthInput(body.auth)
      if (!auth || (existingEndpoint.provider === 'standard_webhooks') !== (auth.type === 'standard_webhooks')) {
        return c.json({ error: 'invalid_auth' }, 400)
      }
      patch.authType = auth.type
      patch.authConfigEncrypted = encryptSecret(JSON.stringify(auth), masterKey)
    }

    const updated = await store.updateEndpoint(c.req.param('id'), c.var.userId, patch)
    if (!updated) return c.json({ error: 'not_found' }, 404)
    if (patch.driftPolicy !== undefined) {
      await store.recordAudit({
        userRef: sha256Hex(c.var.userId),
        action: 'endpoint.drift_policy_changed',
        resourceType: 'endpoint',
        resourceId: updated.id,
        metadata: { driftPolicy: updated.driftPolicy },
      })
    }
    return c.json({ endpoint: sanitizeEndpoint(updated, masterKey, previousMasterKeys) })
  })

  api.delete('/endpoints/:id', async (c) => {
    const endpointId = c.req.param('id')
    const deleted = await store.deleteEndpoint(endpointId, c.var.userId)
    if (!deleted) return c.json({ error: 'not_found' }, 404)
    await store.recordAudit({
      userRef: sha256Hex(c.var.userId),
      action: 'endpoint.deleted',
      resourceType: 'endpoint',
      resourceId: endpointId,
    })
    return c.json({ status: 'deleted' })
  })

  api.post('/endpoints/:id/schema/infer', async (c) => {
    const endpoint = await store.findEndpointForOwner(c.req.param('id'), c.var.userId)
    if (!endpoint) return c.json({ error: 'not_found' }, 404)
    const body = await readJsonBody(c)
    const samples = Array.isArray(body?.samples) ? body.samples : null
    if (!samples || samples.length === 0 || samples.length > 20) {
      return c.json({ error: 'samples_required' }, 400)
    }
    return c.json({ suggestedSchema: inferGoldenSchema(samples) })
  })

  api.get('/events', async (c) => {
    const endpointId = c.req.query('endpointId')
    const rawStatus = c.req.query('status')
    if (rawStatus && !VALID_EVENT_STATUSES.has(rawStatus as EventStatus)) {
      return c.json({ error: 'invalid_status' }, 400)
    }
    const status = rawStatus as EventStatus | undefined
    const provider = c.req.query('provider')
    if (provider && !VALID_PROVIDERS.has(provider as Provider)) return c.json({ error: 'invalid_provider' }, 400)
    const query = c.req.query('q')?.trim()
    if (query && query.length > 255) return c.json({ error: 'query_too_long' }, 400)
    const parseDate = (value: string | undefined) => {
      if (!value) return null
      const parsed = Date.parse(value)
      return Number.isFinite(parsed) ? new Date(parsed).toISOString() : null
    }
    const fromRaw = c.req.query('from')
    const toRaw = c.req.query('to')
    const from = parseDate(fromRaw)
    const to = parseDate(toRaw)
    if ((fromRaw && !from) || (toRaw && !to)) return c.json({ error: 'invalid_date' }, 400)
    const rawLimit = c.req.query('limit')
    const limit = rawLimit === undefined ? 50 : Number(rawLimit)
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) return c.json({ error: 'invalid_limit' }, 400)
    const cursorValue = c.req.query('cursor')
    const cursor = cursorValue ? decodeEventCursor(cursorValue, c.var.userId, masterKey) : undefined
    if (cursorValue && !cursor) return c.json({ error: 'invalid_cursor' }, 400)
    const [events, endpoints] = await Promise.all([
      store.listEventsForOwner(c.var.userId, {
        endpointId, status, provider, from: from ?? undefined, to: to ?? undefined,
        query: query || undefined, cursor: cursor ?? undefined, limit: limit + 1,
      }),
      store.listEndpointsByOwner(c.var.userId),
    ])
    const maskByEndpoint = new Map(endpoints.map((ep) => [ep.id, ep.maskPaths ?? []]))
    const hasMore = events.length > limit
    const page = events.slice(0, limit)
    const last = page.at(-1)
    return c.json({
      events: page.map((ev) => sanitizeEvent(ev, maskByEndpoint.get(ev.endpointId) ?? [])),
      nextCursor: hasMore && last
        ? encodeEventCursor(c.var.userId, last.receivedAtIso, last.id, masterKey)
        : null,
    })
  })

  api.get('/events/:id', async (c) => {
    const event = await store.findEventForOwner(c.req.param('id'), c.var.userId)
    if (!event) return c.json({ error: 'not_found' }, 404)
    const [endpoint, attempts] = await Promise.all([
      store.findEndpointForOwner(event.endpointId, c.var.userId),
      store.listDeliveryAttempts(event.id),
    ])
    return c.json({ event: sanitizeEvent(event, endpoint?.maskPaths ?? []), attempts })
  })

  api.get('/events/:id/attempts', async (c) => {
    const event = await store.findEventForOwner(c.req.param('id'), c.var.userId)
    if (!event) return c.json({ error: 'not_found' }, 404)
    const attempts = await store.listDeliveryAttempts(event.id)
    return c.json({ attempts })
  })

  api.post('/events/replay-batch', async (c) => {
    const body = await readJsonBody(c)
    if (!body || !Array.isArray(body.eventIds) || body.eventIds.length < 1 || body.eventIds.length > 25 ||
        body.eventIds.some((id) => typeof id !== 'string' || !EVENT_ID_RE.test(id)) ||
        (body.dryRun !== undefined && typeof body.dryRun !== 'boolean')) {
      return c.json({ error: 'invalid_replay_batch' }, 400)
    }
    const eventIds = [...new Set(body.eventIds as string[])]
    const batchLimit = replayBatchRateLimit('replay_batch', c.var.userId)
    const eventLimit = replayEventsRateLimit('replay_events', c.var.userId, eventIds.length)
    if (!batchLimit.allowed || !eventLimit.allowed) {
      const retryAfter = Math.max(batchLimit.retryAfterSec, eventLimit.retryAfterSec)
      c.header('Retry-After', String(retryAfter))
      return c.json({ error: 'rate_limited' }, 429)
    }
    const nowIso = new Date(nowMs()).toISOString()
    if (body.dryRun) {
      const preview = await Promise.all(eventIds.map(async (id) => {
        const event = await store.findEventForOwner(id, c.var.userId)
        if (!event) return { eventId: id, outcome: 'skipped', reason: 'not_found' }
        if (event.status === 'erased' || event.rawBody.byteLength === 0) {
          return { eventId: id, outcome: 'skipped', reason: 'erased' }
        }
        if (event.leaseExpiresAtIso && event.leaseExpiresAtIso > nowIso) {
          return { eventId: id, outcome: 'skipped', reason: 'busy' }
        }
        if (event.status !== 'dlq' && event.status !== 'drift_detected') {
          return { eventId: id, outcome: 'skipped', reason: 'not_replayable' }
        }
        return { eventId: id, outcome: 'eligible' }
      }))
      await store.recordAudit({
        userRef: sha256Hex(c.var.userId),
        action: 'event.replay_batch_dry_run',
        resourceType: 'webhook_event_batch',
        resourceId: c.var.userId,
        metadata: { eventIds },
      })
      return c.json({
        dryRun: true,
        eligibleCount: preview.filter((item) => item.outcome === 'eligible').length,
        skippedCount: preview.filter((item) => item.outcome === 'skipped').length,
        events: preview,
      })
    }
    const results = await Promise.all(eventIds.map(async (eventId) => ({
      eventId,
      outcome: await store.queueEventForReplay(eventId, c.var.userId, nowIso, ['dlq', 'drift_detected']),
    })))
    const queuedEventIds = results.filter((item) => item.outcome === 'queued').map((item) => item.eventId)
    const skippedCount = results.length - queuedEventIds.length
    if (queuedEventIds.length > 0) {
      await store.recordAudit({
        userRef: sha256Hex(c.var.userId),
        action: 'event.replay_batch_queued',
        resourceType: 'webhook_event_batch',
        resourceId: c.var.userId,
        metadata: { eventIds: queuedEventIds, skippedCount },
      })
      metrics.incCounter('driftheal_replay_batches_total', { outcome: 'queued' })
      config.onEventAccepted?.()
    }
    return c.json({
      dryRun: false,
      acceptedCount: queuedEventIds.length,
      skippedCount,
      events: results,
    })
  })

  api.post('/events/:id/replay', async (c) => {
    const res = await replayEvent(c.req.param('id'), c.var.userId, {
      store,
      masterKey,
      previousMasterKeys,
      deliver: config.deliver,
      urlPolicy: config.urlPolicy,
      suggestRule: config.suggestRule,
      notifyDrift: config.notifyDrift,
      nowMs,
      metrics,
      logger,
    })
    if (!res.ok) {
      metrics.incCounter('driftheal_replays_total', { outcome: res.reason })
      return c.json({ error: res.reason }, res.reason === 'not_found' ? 404 : 409)
    }
    config.onEventAccepted?.()
    metrics.incCounter('driftheal_replays_total', { outcome: res.outcome })
    return c.json(res)
  })

  api.get('/rules', async (c) => {
    const rules = await store.listHealingRulesForOwner(c.var.userId, c.req.query('endpointId'))
    return c.json({ rules })
  })

  api.post('/rules/:id/test', async (c) => {
    const rule = await store.findHealingRuleForOwner(c.req.param('id'), c.var.userId)
    if (!rule) return c.json({ error: 'not_found' }, 404)
    const endpoint = await store.findEndpointForOwner(rule.endpointId, c.var.userId)
    if (!endpoint?.goldenSchema) return c.json({ error: 'golden_schema_missing' }, 400)
    const body = await readJsonBody(c)
    if (!body || !('sample' in body)) return c.json({ error: 'sample_required' }, 400)
    const expression =
      typeof body.jsonataExpression === 'string'
        ? body.jsonataExpression
        : rule.jsonataExpression
    const result = await runSafeJsonataTransform({
      expression,
      payload: body.sample,
      goldenSchema: endpoint.goldenSchema,
    })
    if (!result.ok && result.reason === 'pool_saturated') {
      c.header('Retry-After', '1')
      return c.json({ error: 'transform_busy' }, 503)
    }
    return result.ok
      ? c.json({
          ok: true,
          maskedOutput: maskForLogOrAi(result.value, { customPaths: endpoint.maskPaths }),
        })
      : c.json({ ok: false, reason: result.reason, schemaErrors: result.schemaErrors ?? [] }, 422)
  })

  api.post('/rules/:id/approve', async (c) => {
    const rule = await store.findHealingRuleForOwner(c.req.param('id'), c.var.userId)
    if (!rule) return c.json({ error: 'not_found' }, 404)
    if (rule.status !== 'proposed') return c.json({ error: 'rule_not_proposed' }, 409)
    const updated = await store.setHealingRuleStatus(rule.id, c.var.userId, 'approved', c.var.userId)
    if (!updated) return c.json({ error: 'rule_not_proposed' }, 409)
    const requeuedEvents = await store.requeueDriftedEventsForRule(
      rule.endpointId,
      c.var.userId,
      rule.schemaFingerprint,
      new Date(nowMs()).toISOString(),
    )
    if (requeuedEvents > 0) {
      if (config.processImmediately) {
        await processDueEvents({
          store,
          masterKey,
          previousMasterKeys,
          deliver: config.deliver,
          urlPolicy: config.urlPolicy,
          suggestRule: config.suggestRule,
          notifyDrift: config.notifyDrift,
          nowMs,
          metrics,
          logger,
        })
      } else {
        config.onEventAccepted?.()
      }
    }
    await store.recordAudit({
      userRef: sha256Hex(c.var.userId),
      action: 'rule.approved',
      resourceType: 'healing_rule',
      resourceId: rule.id,
    })
    return c.json({ rule: updated, requeuedEvents })
  })

  api.post('/rules/:id/reject', async (c) => {
    const rule = await store.findHealingRuleForOwner(c.req.param('id'), c.var.userId)
    if (!rule) return c.json({ error: 'not_found' }, 404)
    if (rule.status !== 'proposed') return c.json({ error: 'rule_not_proposed' }, 409)
    const updated = await store.setHealingRuleStatus(rule.id, c.var.userId, 'rejected', null)
    if (!updated) return c.json({ error: 'rule_not_proposed' }, 409)
    await store.recordAudit({
      userRef: sha256Hex(c.var.userId),
      action: 'rule.rejected',
      resourceType: 'healing_rule',
      resourceId: updated.id,
    })
    return c.json({ rule: updated })
  })

  api.post('/rules/:id/revoke', async (c) => {
    const rule = await store.findHealingRuleForOwner(c.req.param('id'), c.var.userId)
    if (!rule) return c.json({ error: 'not_found' }, 404)
    if (rule.status !== 'approved') return c.json({ error: 'rule_not_approved' }, 409)
    const revoked = await store.revokeHealingRule(rule.id, c.var.userId)
    if (!revoked) return c.json({ error: 'rule_not_approved' }, 409)
    await store.recordAudit({
      userRef: sha256Hex(c.var.userId),
      action: 'rule.revoked',
      resourceType: 'healing_rule',
      resourceId: revoked.id,
    })
    return c.json({ rule: revoked })
  })

  app.route('/api', api)
  return app
}
