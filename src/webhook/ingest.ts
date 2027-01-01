import { createHash } from 'node:crypto'
import { verifyEndpointRequest, type EndpointAuthConfig, type Provider } from './auth.ts'
import { sanitizeHeadersForStorage } from './mask.ts'

export const DEFAULT_MAX_BODY_BYTES = 1024 * 1024
const MAX_IDEMPOTENCY_KEY_LENGTH = 255

export interface EndpointConfig {
  id: string
  ownerId: string
  provider: Provider
  active: boolean
  auth: EndpointAuthConfig
  maxBodyBytes?: number
}

export interface NewWebhookEvent {
  endpointId: string
  ownerId: string
  provider: Provider
  idempotencyKey: string | null
  contentType: string | null
  safeHeaders: Record<string, string>
  rawBody: Uint8Array
  rawBodySha256: string
  authMethod: EndpointAuthConfig['type']
  receivedAtIso: string
}

export interface WebhookStore {
  saveEvent(event: NewWebhookEvent): Promise<{ outcome: 'stored' | 'duplicate' | 'conflict'; eventId: string }>
}

export interface IngestInput {
  endpoint: EndpointConfig
  headers: Headers
  rawBody: Uint8Array
  store: WebhookStore
  nowMs?: number
  afterAuth?: () => { allowed: boolean; retryAfterSec: number }
  onAuthFailure?: () => { allowed: boolean; retryAfterSec: number }
}

export type IngestResult =
  | { status: 202; body: { status: 'accepted'; eventId: string } }
  | { status: 200; body: { status: 'duplicate'; eventId: string } }
  | { status: 409; body: { status: 'error'; reason: 'idempotency_conflict' } }
  | { status: 429; body: { status: 'error'; reason: 'rate_limited' }; retryAfterSec: number }
  | {
      status: 400 | 401 | 404 | 413 | 500 | 503
      body: { status: 'error'; reason: string }
    }

function extractIdempotencyKey(
  provider: Provider,
  headers: Headers,
  payload: unknown,
): string | null {
  const fromHeader = (
    provider === 'shopify'
      ? headers.get('x-shopify-webhook-id')
      : provider === 'standard_webhooks'
        ? headers.get('webhook-id')
        : headers.get('x-idempotency-key')
  )?.trim()
  if (fromHeader && fromHeader.length > 0 && fromHeader.length <= MAX_IDEMPOTENCY_KEY_LENGTH) {
    return fromHeader
  }
  // Only Stripe guarantees payload.id is a unique event delivery identifier (evt_...).
  // For other providers payload.id is usually an entity ID (e.g. order_1), so using it
  // would silently drop subsequent updates like order_1/paid.
  if (provider === 'stripe' && payload && typeof payload === 'object' && !Array.isArray(payload)) {
    const candidate = (payload as Record<string, unknown>).id
    if (
      typeof candidate === 'string' &&
      candidate.length > 0 &&
      candidate.length <= MAX_IDEMPOTENCY_KEY_LENGTH
    ) {
      return candidate
    }
  }
  return null
}

export async function ingestWebhook(input: IngestInput): Promise<IngestResult> {
  const { endpoint, headers, rawBody, store } = input
  const nowMs = input.nowMs ?? Date.now()
  const maxBodyBytes = Math.min(endpoint.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_BODY_BYTES)

  if (!endpoint.active) {
    return { status: 404, body: { status: 'error', reason: 'not_found' } }
  }
  if (rawBody.byteLength > maxBodyBytes) {
    return { status: 413, body: { status: 'error', reason: 'payload_too_large' } }
  }

  // Authenticate on raw bytes before decoding or parsing JSON.
  const auth = verifyEndpointRequest(endpoint.auth, headers, rawBody, Math.floor(nowMs / 1000))
  if (!auth.ok) {
    if (auth.reason !== 'not_configured') {
      const failureLimit = input.onAuthFailure?.()
      if (failureLimit && !failureLimit.allowed) {
        return {
          status: 429,
          body: { status: 'error', reason: 'rate_limited' },
          retryAfterSec: failureLimit.retryAfterSec,
        }
      }
    }
    return auth.reason === 'not_configured'
      ? { status: 500, body: { status: 'error', reason: 'auth_not_configured' } }
      : { status: 401, body: { status: 'error', reason: 'invalid_credentials' } }
  }

  const admission = input.afterAuth?.()
  if (admission && !admission.allowed) {
    return {
      status: 429,
      body: { status: 'error', reason: 'rate_limited' },
      retryAfterSec: admission.retryAfterSec,
    }
  }

  let parsedPayload: unknown
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(rawBody)
    parsedPayload = JSON.parse(text)
  } catch {
    return { status: 400, body: { status: 'error', reason: 'invalid_json' } }
  }

  const rawBodySha256 = createHash('sha256').update(rawBody).digest('hex')
  const event: NewWebhookEvent = {
    endpointId: endpoint.id,
    ownerId: endpoint.ownerId,
    provider: endpoint.provider,
    idempotencyKey: extractIdempotencyKey(endpoint.provider, headers, parsedPayload),
    contentType: headers.get('content-type'),
    safeHeaders: sanitizeHeadersForStorage(headers),
    rawBody: Uint8Array.from(rawBody),
    rawBodySha256,
    authMethod: auth.method,
    receivedAtIso: new Date(nowMs).toISOString(),
  }

  try {
    const saved = await store.saveEvent(event)
    if (saved.outcome === 'duplicate') {
      return { status: 200, body: { status: 'duplicate', eventId: saved.eventId } }
    }
    if (saved.outcome === 'conflict') {
      return { status: 409, body: { status: 'error', reason: 'idempotency_conflict' } }
    }
    return { status: 202, body: { status: 'accepted', eventId: saved.eventId } }
  } catch {
    return { status: 503, body: { status: 'error', reason: 'storage_unavailable' } }
  }
}
