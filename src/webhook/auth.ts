import { createHash, createHmac, timingSafeEqual } from 'node:crypto'

export type Provider = 'custom' | 'n8n' | 'make' | 'zapier' | 'shopify' | 'stripe'

export type EndpointAuthConfig =
  | { type: 'shared_secret'; headerName: string; secret: string }
  | { type: 'bearer'; secret: string }
  | { type: 'basic'; username: string; password: string }
  | { type: 'shopify_hmac'; secret: string }
  | { type: 'stripe_signature'; secret: string; toleranceSec?: number }

export type AuthResult =
  | { ok: true; method: EndpointAuthConfig['type'] }
  | { ok: false; reason: 'not_configured' | 'invalid_credentials' }

const DEFAULT_STRIPE_TOLERANCE_SEC = 300
const STRICT_BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/
const DIGITS_RE = /^\d+$/

export function safeEqual(a: string | Uint8Array, b: string | Uint8Array): boolean {
  // Hash both sides to fixed 32-byte digests so timingSafeEqual never throws or leaks length.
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
  if (encoded.length === 0 || encoded.length % 4 !== 0 || !STRICT_BASE64_RE.test(encoded)) {
    return { ok: false, reason: 'invalid_credentials' }
  }
  let decoded: string
  try {
    decoded = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.from(encoded, 'base64'))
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
  }
}
