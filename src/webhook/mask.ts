const ALLOWED_METADATA_HEADERS = new Set([
  'content-type',
  'content-length',
  'user-agent',
  'x-request-id',
  'x-idempotency-key',
  'x-shopify-topic',
  'x-shopify-shop-domain',
  'x-shopify-webhook-id',
  'x-shopify-api-version',
  'stripe-webhook-attempt',
])

const SENSITIVE_KEY_RE =
  /(^|_)(email|e_mail|phone|tel|mobile|address|street|zip|postal|card|cvv|cvc|pan|iban|account_number|ssn|password|passwd|secret|token|api_key|apikey|private_key|session_id|bearer|authorization|cookie|signature|tax_id|ip|ip_address)($|_)/i

const EMAIL_RE = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi
const MAX_MASK_DEPTH = 12

export function sanitizeHeadersForStorage(headers: Headers): Record<string, string> {
  const safe: Record<string, string> = {}
  headers.forEach((value, key) => {
    const normalized = key.toLowerCase()
    if (ALLOWED_METADATA_HEADERS.has(normalized)) {
      safe[normalized] = value
    }
  })
  return safe
}

export function maskForLogOrAi(value: unknown): unknown {
  return maskNode(value, 0, new WeakSet<object>())
}

function maskNode(value: unknown, depth: number, seen: WeakSet<object>): unknown {
  if (depth > MAX_MASK_DEPTH) {
    return '[TRUNCATED_DEPTH]'
  }
  if (typeof value === 'string') {
    return value.replace(EMAIL_RE, '[REDACTED_EMAIL]')
  }
  if (value === null || typeof value !== 'object') {
    return value
  }
  if (seen.has(value)) {
    return '[CIRCULAR]'
  }
  seen.add(value)

  if (Array.isArray(value)) {
    return value.map((item) => maskNode(item, depth + 1, seen))
  }

  const output: Record<string, unknown> = {}
  for (const [key, entry] of Object.entries(value)) {
    const normalizedKey = key.replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/-/g, '_')
    output[key] = SENSITIVE_KEY_RE.test(normalizedKey)
      ? '[REDACTED]'
      : maskNode(entry, depth + 1, seen)
  }
  return output
}
