import { createHmac, randomBytes } from 'node:crypto'
import type { HttpBindings } from '@hono/node-server'
import type { RuleSuggester } from './ai/suggest.ts'
import { decryptSecretWithKeyRing } from './crypto/secrets.ts'
import type { TargetUrlPolicy } from './delivery/ssrf.ts'
import type { DeliverFn } from './delivery/worker.ts'
import type { PasswordResetEmailSender } from './notify/email.ts'
import type { DriftNotifier, TelegramConfig } from './notify/telegram.ts'
import type { TurnstileConfig } from './auth/turnstile.ts'
import type { Logger } from './observability/logger.ts'
import type { MetricsRegistry } from './observability/metrics.ts'
import type {
  ApiTokenScope,
  DriftHealStore,
  EndpointRecord,
  HealingRuleRecord,
  WebhookEventRecord,
} from './store/types.ts'
import {
  isValidHttpHeaderName,
  isValidStandardWebhooksConfig,
  safeEqual,
  type EndpointAuthConfig,
} from './webhook/auth.ts'
import { maskForLogOrAi, redactFreeText } from './webhook/mask.ts'

export const EVENT_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
export const MAX_EMAIL_LENGTH = 254
export const MAX_USER_NAME_LENGTH = 100
export const MAX_ENDPOINT_NAME_LENGTH = 120
export const MAX_TARGET_URL_LENGTH = 2048
export const MAX_TARGET_SECRET_LENGTH = 4096
const SIMPLE_EMAIL_RE = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/
const RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'

export function isValidEmail(value: string): boolean {
  return value.length >= 3 && value.length <= MAX_EMAIL_LENGTH && SIMPLE_EMAIL_RE.test(value)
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
  trustRealIpHeader?: boolean
  trustedProxyHops?: number
  authRateLimitMax?: number
  webhookRateLimitMax?: number
  webhookPreAuthRateLimitMax?: number
  webhookAuthFailureRateLimitMax?: number
  replayEventsRateLimitMax?: number
  checkReady?: () => Promise<boolean>
  metricsToken?: string
  metrics?: MetricsRegistry
  logger?: Logger
  maintenanceMode?: boolean
  maintenanceRetryAfterSec?: number
  requireTotpMfa?: boolean
}

export type AppEnv = {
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

export function createRecoveryCodes(): string[] {
  return Array.from({ length: 10 }, () => {
    // 26 base32 characters carry 130 bits, so a plain SHA-256 lookup hash is safe.
    const raw = [...randomBytes(26)].map((byte) => RECOVERY_ALPHABET[byte & 31]).join('')
    return `${raw.slice(0, 8)}-${raw.slice(8, 17)}-${raw.slice(17)}`
  })
}

export function normalizeRecoveryCode(value: string): string | null {
  const normalized = value.toUpperCase().replace(/[\s-]/g, '')
  return /^[A-HJ-NP-Z2-9]{26}$/.test(normalized) ? normalized : null
}

export function sessionDeviceLabel(userAgent: string): string {
  const browser = /Edg\//.test(userAgent) ? 'Edge' : /Firefox\//.test(userAgent) ? 'Firefox' : /Chrome\//.test(userAgent) ? 'Chrome' : /Safari\//.test(userAgent) ? 'Safari' : 'Browser'
  const platform = /Android/.test(userAgent) ? 'Android' : /iPhone|iPad|iPod/.test(userAgent) ? 'iOS' : /Windows/.test(userAgent) ? 'Windows' : /Mac OS X/.test(userAgent) ? 'macOS' : /Linux/.test(userAgent) ? 'Linux' : ''
  return platform ? `${browser} on ${platform}` : browser
}

export function encodeEventCursor(ownerId: string, receivedAtIso: string, id: string, key: Buffer): string {
  const payload = Buffer.from(JSON.stringify({ ownerId, receivedAtIso, id })).toString('base64url')
  const signature = createHmac('sha256', key).update(`event-cursor:${payload}`).digest('base64url')
  return `${payload}.${signature}`
}

export function decodeEventCursor(value: string, ownerId: string, key: Buffer): { receivedAtIso: string; id: string } | null {
  if (value.length > 2048) return null
  const [payload, signature, extra] = value.split('.')
  if (!payload || !signature || extra !== undefined) return null
  const expected = createHmac('sha256', key).update(`event-cursor:${payload}`).digest('base64url')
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

export function sanitizeEndpoint(ep: EndpointRecord, masterKey?: Buffer, previousMasterKeys: Buffer[] = []) {
  let standardAuth: Partial<{ algorithm: 'v1' | 'v2a'; endpointId: string }> = {}
  if (ep.authType === 'standard_webhooks' && ep.authConfigEncrypted && masterKey) {
    try {
      const auth = JSON.parse(
        decryptSecretWithKeyRing(
          ep.authConfigEncrypted,
          masterKey,
          { scope: 'endpoint', id: ep.id, ownerId: ep.ownerId, purpose: 'auth_config' },
          previousMasterKeys,
        ),
      ) as {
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

export function sanitizeRule(rule: HealingRuleRecord) {
  return {
    id: rule.id,
    endpointId: rule.endpointId,
    schemaFingerprint: rule.schemaFingerprint,
    jsonataExpression: rule.jsonataExpression,
    explanation: rule.explanation,
    sampleDiffMasked: rule.sampleDiffMasked,
    status: rule.status,
    source: rule.source,
    version: rule.version,
    usageCount: rule.usageCount,
    createdAtIso: rule.createdAtIso,
    updatedAtIso: rule.updatedAtIso,
  }
}

export function normalizeSupportEmail(value?: string): string | null {
  const email = value?.trim() ?? ''
  return isValidEmail(email) ? email : null
}

export function sanitizeEvent(ev: WebhookEventRecord, customMaskPaths: string[] = []) {
  let maskedPayload: unknown = null
  if (ev.status !== 'erased' && ev.rawBody.byteLength > 0) {
    try {
      const parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(ev.rawBody))
      maskedPayload = maskForLogOrAi(parsed, { customPaths: customMaskPaths })
    } catch {
      maskedPayload = '[UNPARSEABLE]'
    }
  }
  const driftSummary = ev.driftSummary
    ? ev.driftSummary.map((item) => ({
        ...item,
        path: redactFreeText(item.path),
      }))
    : null
  return {
    id: ev.id,
    endpointId: ev.endpointId,
    provider: ev.provider,
    status: ev.status,
    authMethod: ev.authMethod,
    idempotencyKey: ev.idempotencyKey,
    schemaFingerprint: ev.schemaFingerprint,
    driftSummary,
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

export function parseAuthInput(input: unknown): EndpointAuthConfig | null {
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

export async function readJsonBody(c: { req: { text(): Promise<string> } }): Promise<Record<string, unknown> | null> {
  try {
    const parsed = JSON.parse(await c.req.text())
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null
  } catch {
    return null
  }
}
