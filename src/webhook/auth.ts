import { createHash, createHmac, createPublicKey, timingSafeEqual, verify } from 'node:crypto'

export type Provider = 'custom' | 'n8n' | 'make' | 'zapier' | 'shopify' | 'stripe' | 'standard_webhooks'

const HTTP_HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/

export function isValidHttpHeaderName(value: string): boolean {
  return HTTP_HEADER_NAME_RE.test(value)
}

export type StandardWebhookAlgorithm = 'v1' | 'v2a'

export type EndpointAuthConfig =
  | { type: 'shared_secret'; headerName: string; secret: string }
  | { type: 'bearer'; secret: string }
  | { type: 'basic'; username: string; password: string }
  | { type: 'shopify_hmac'; secret: string }
  | { type: 'stripe_signature'; secret: string; toleranceSec?: number }
  | {
      type: 'standard_webhooks'
      algorithm: StandardWebhookAlgorithm
      currentKey: string
      previousKeys?: string[]
      endpointId?: string
      toleranceSec?: number
    }

export type AuthResult =
  | { ok: true; method: EndpointAuthConfig['type'] }
  | { ok: false; reason: 'not_configured' | 'invalid_credentials' }

const DEFAULT_STRIPE_TOLERANCE_SEC = 300
const STRICT_BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/
const DIGITS_RE = /^\d+$/
const STANDARD_WEBHOOK_DEFAULT_TOLERANCE_SEC = 300
const STANDARD_WEBHOOK_MAX_HEADER_BYTES = 8192
const STANDARD_WEBHOOK_MAX_SIGNATURES = 16
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex')

function decodeCanonicalBase64(value: string): Buffer | null {
  if (!value || value.length > 1024 || !STRICT_BASE64_RE.test(value) || value.length % 4 !== 0) {
    return null
  }
  const decoded = Buffer.from(value, 'base64')
  return decoded.toString('base64') === value ? decoded : null
}

function standardSecretBytes(value: string): Buffer | null {
  if (!value.startsWith('whsec_')) return null
  const decoded = decodeCanonicalBase64(value.slice(6))
  return decoded && decoded.byteLength >= 24 && decoded.byteLength <= 64 ? decoded : null
}

function standardPublicKey(value: string): ReturnType<typeof createPublicKey> | null {
  if (!value.startsWith('whpk_')) return null
  const raw = decodeCanonicalBase64(value.slice(5))
  if (!raw || (raw.byteLength !== 32 && raw.byteLength !== ED25519_SPKI_PREFIX.byteLength + 32)) return null
  try {
    return createPublicKey({
      key: raw.byteLength === 32 ? Buffer.concat([ED25519_SPKI_PREFIX, raw]) : raw,
      format: 'der',
      type: 'spki',
    })
  } catch {
    return null
  }
}

export function isValidStandardWebhooksConfig(
  config: Extract<EndpointAuthConfig, { type: 'standard_webhooks' }>,
): boolean {
  const keys = [config.currentKey, ...(config.previousKeys ?? [])]
  if (keys.length < 1 || keys.length > 3 || keys.some((key) => typeof key !== 'string')) return false
  if (config.toleranceSec !== undefined &&
      (!Number.isSafeInteger(config.toleranceSec) || config.toleranceSec < 1 || config.toleranceSec > 3600)) {
    return false
  }
  if (config.algorithm === 'v1') {
    return !config.endpointId && keys.every((key) => standardSecretBytes(key) !== null)
  }
  if (config.algorithm !== 'v2a' || typeof config.endpointId !== 'string' ||
      config.endpointId.length < 1 || config.endpointId.length > 255 || config.endpointId.includes('.')) {
    return false
  }
  return keys.every((key) => standardPublicKey(key) !== null)
}

function verifyStandardWebhooks(
  rawBody: Uint8Array,
  headers: Headers,
  config: Extract<EndpointAuthConfig, { type: 'standard_webhooks' }>,
  nowSec: number,
): AuthResult {
  const messageId = headers.get('webhook-id')
  const timestampRaw = headers.get('webhook-timestamp')
  const signatureHeader = headers.get('webhook-signature')
  if (!messageId || messageId.length > 255 || messageId.includes('.') || !timestampRaw || !signatureHeader ||
      Buffer.byteLength(signatureHeader, 'utf8') > STANDARD_WEBHOOK_MAX_HEADER_BYTES ||
      !/^\d{1,16}$/.test(timestampRaw)) {
    return { ok: false, reason: 'invalid_credentials' }
  }
  const timestamp = Number(timestampRaw)
  const toleranceSec = config.toleranceSec ?? STANDARD_WEBHOOK_DEFAULT_TOLERANCE_SEC
  if (!Number.isSafeInteger(timestamp) || Math.abs(nowSec - timestamp) > toleranceSec) {
    return { ok: false, reason: 'invalid_credentials' }
  }

  const signedPrefix = config.algorithm === 'v2a'
    ? `${config.endpointId}.${messageId}.${timestampRaw}.`
    : `${messageId}.${timestampRaw}.`
  const signedContent = Buffer.concat([Buffer.from(signedPrefix, 'utf8'), Buffer.from(rawBody)])
  const signatures = signatureHeader.trim().split(/\s+/).slice(0, STANDARD_WEBHOOK_MAX_SIGNATURES)
  let matched = false

  if (config.algorithm === 'v1') {
    const expectedKeys = [config.currentKey, ...(config.previousKeys ?? [])]
      .map(standardSecretBytes)
      .filter((key): key is Buffer => key !== null)
    for (const entry of signatures) {
      const comma = entry.indexOf(',')
      if (comma <= 0 || entry.slice(0, comma) !== 'v1') continue
      const candidate = decodeCanonicalBase64(entry.slice(comma + 1))
      if (!candidate || candidate.byteLength !== 32) continue
      for (const key of expectedKeys) {
        const expected = createHmac('sha256', key).update(signedContent).digest()
        if (safeEqual(candidate, expected)) matched = true
      }
    }
  } else {
    const publicKeys = [config.currentKey, ...(config.previousKeys ?? [])]
      .map(standardPublicKey)
      .filter((key): key is NonNullable<typeof key> => key !== null)
    const digest = createHash('sha256').update(signedContent).digest()
    for (const entry of signatures) {
      const comma = entry.indexOf(',')
      if (comma <= 0 || entry.slice(0, comma) !== 'v2a') continue
      const candidate = decodeCanonicalBase64(entry.slice(comma + 1))
      if (!candidate || candidate.byteLength !== 64) continue
      for (const key of publicKeys) {
        try {
          if (verify(null, digest, key, candidate)) matched = true
        } catch {
          // Invalid signatures are ignored; the request is rejected if none match.
        }
      }
    }
  }
  return matched
    ? { ok: true, method: 'standard_webhooks' }
    : { ok: false, reason: 'invalid_credentials' }
}

export function safeEqual(a: string | Uint8Array, b: string | Uint8Array): boolean {
  // Hash both sides to ephemeral fixed-length operands for timingSafeEqual; never persist them as password hashes.
  const digestA = createHash('sha256').update(a).digest()
  const digestB = createHash('sha256').update(b).digest()
  return timingSafeEqual(digestA, digestB)
}

export function verifySharedSecretHeader(
  headers: Headers,
  expectedSecret: string,
  headerName = 'x-webhook-secret',
): AuthResult {
  if (!expectedSecret) {
    return { ok: false, reason: 'not_configured' }
  }
  if (!isValidHttpHeaderName(headerName)) {
    return { ok: false, reason: 'invalid_credentials' }
  }
  const received = headers.get(headerName)
  if (!received || !safeEqual(received, expectedSecret)) {
    return { ok: false, reason: 'invalid_credentials' }
  }
  return { ok: true, method: 'shared_secret' }
}

export function verifyBearerToken(headers: Headers, expectedSecret: string): AuthResult {
  if (!expectedSecret) {
    return { ok: false, reason: 'not_configured' }
  }
  const authorization = headers.get('authorization')
  const match = authorization?.match(/^Bearer\s+(.+)$/i)
  if (!match || !safeEqual(match[1].trim(), expectedSecret)) {
    return { ok: false, reason: 'invalid_credentials' }
  }
  return { ok: true, method: 'bearer' }
}

export function verifyBasicAuth(
  headers: Headers,
  username: string,
  password: string,
): AuthResult {
  if (!username || !password) {
    return { ok: false, reason: 'not_configured' }
  }
  const authorization = headers.get('authorization')
  const match = authorization?.match(/^Basic\s+(.+)$/i)
  if (!match) {
    return { ok: false, reason: 'invalid_credentials' }
  }
  const encoded = match[1].trim()
  if (
    encoded.length === 0 ||
    !STRICT_BASE64_RE.test(encoded) ||
    encoded.length % 4 === 1 ||
    (encoded.includes('=') && encoded.length % 4 !== 0)
  ) {
    return { ok: false, reason: 'invalid_credentials' }
  }
  const padded = encoded.length % 4 === 0 ? encoded : encoded.padEnd(encoded.length + (4 - (encoded.length % 4)), '=')
  let decoded: string
  try {
    decoded = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.from(padded, 'base64'))
  } catch {
    return { ok: false, reason: 'invalid_credentials' }
  }
  if (!safeEqual(decoded, `${username}:${password}`)) {
    return { ok: false, reason: 'invalid_credentials' }
  }
  return { ok: true, method: 'basic' }
}

export function verifyShopifyHmac(
  rawBody: Uint8Array,
  headers: Headers,
  secret: string,
): AuthResult {
  if (!secret) {
    return { ok: false, reason: 'not_configured' }
  }
  const received = headers.get('x-shopify-hmac-sha256')
  if (!received) {
    return { ok: false, reason: 'invalid_credentials' }
  }
  const expected = createHmac('sha256', secret).update(rawBody).digest('base64')
  if (!safeEqual(received, expected)) {
    return { ok: false, reason: 'invalid_credentials' }
  }
  return { ok: true, method: 'shopify_hmac' }
}

export function verifyStripeSignature(
  rawBody: Uint8Array,
  headers: Headers,
  secret: string,
  nowSec: number,
  toleranceSec = DEFAULT_STRIPE_TOLERANCE_SEC,
): AuthResult {
  if (!secret) {
    return { ok: false, reason: 'not_configured' }
  }
  const header = headers.get('stripe-signature')
  if (!header) {
    return { ok: false, reason: 'invalid_credentials' }
  }

  let timestampRaw: string | null = null
  const v1Signatures: string[] = []
  for (const part of header.split(',')) {
    const eqIndex = part.indexOf('=')
    if (eqIndex <= 0) continue
    const key = part.slice(0, eqIndex).trim()
    const value = part.slice(eqIndex + 1).trim()
    if (key === 't' && !timestampRaw) {
      timestampRaw = value
    } else if (key === 'v1' && value) {
      // Ignore v0: Stripe includes it as a fake signature on test events.
      v1Signatures.push(value)
    }
  }

  if (!timestampRaw || !DIGITS_RE.test(timestampRaw) || v1Signatures.length === 0) {
    return { ok: false, reason: 'invalid_credentials' }
  }
  const timestamp = Number(timestampRaw)
  if (!Number.isSafeInteger(timestamp) || Math.abs(nowSec - timestamp) > toleranceSec) {
    return { ok: false, reason: 'invalid_credentials' }
  }

  const prefix = Buffer.from(`${timestampRaw}.`, 'utf8')
  const expected = createHmac('sha256', secret)
    .update(prefix)
    .update(rawBody)
    .digest('hex')

  let matched = false
  for (const candidate of v1Signatures) {
    if (safeEqual(candidate, expected)) {
      matched = true
    }
  }
  return matched
    ? { ok: true, method: 'stripe_signature' }
    : { ok: false, reason: 'invalid_credentials' }
}

export function verifyEndpointRequest(
  auth: EndpointAuthConfig,
  headers: Headers,
  rawBody: Uint8Array,
  nowSec: number,
): AuthResult {
  switch (auth.type) {
    case 'shared_secret':
      return verifySharedSecretHeader(headers, auth.secret, auth.headerName)
    case 'bearer':
      return verifyBearerToken(headers, auth.secret)
    case 'basic':
      return verifyBasicAuth(headers, auth.username, auth.password)
    case 'shopify_hmac':
      return verifyShopifyHmac(rawBody, headers, auth.secret)
    case 'stripe_signature':
      return verifyStripeSignature(rawBody, headers, auth.secret, nowSec, auth.toleranceSec)
    case 'standard_webhooks':
      if (!isValidStandardWebhooksConfig(auth)) return { ok: false, reason: 'not_configured' }
      return verifyStandardWebhooks(rawBody, headers, auth, nowSec)
  }
}
