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

const SENSITIVE_KEY_EXACT = new Set([
  'email',
  'e_mail',
  'phone',
  'phone_number',
  'tel',
  'telephone',
  'mobile',
  'mobile_number',
  'address',
  'street',
  'street_address',
  'home_address',
  'billing_address',
  'shipping_address',
  'zip',
  'zip_code',
  'postal',
  'postal_code',
  'card',
  'card_number',
  'credit_card',
  'debit_card',
  'cvv',
  'cvc',
  'pan',
  'iban',
  'bic',
  'routing_number',
  'account_number',
  'bank_account',
  'ssn',
  'social_security',
  'social_security_number',
  'national_id',
  'national_identifier',
  'personal_id',
  'personal_identifier',
  'client_identifier',
  'customer_identifier',
  'tax_id',
  'passport',
  'passport_number',
  'driver_license',
  'birth_date',
  'birthdate',
  'date_of_birth',
  'dob',
  'customer_birth_date',
  'password',
  'passwd',
  'passcode',
  'pin',
  'secret',
  'client_secret',
  'webhook_secret',
  'signing_secret',
  'token',
  'access_token',
  'refresh_token',
  'id_token',
  'session_token',
  'csrf_token',
  'reset_token',
  'recovery_code',
  'backup_code',
  'otp',
  'api_key',
  'apikey',
  'private_key',
  'session_id',
  'bearer',
  'authorization',
  'cookie',
  'set_cookie',
  'signature',
  'payment_reference',
  'ip',
  'ip_address',
  'client_ip',
  'remote_ip',
])

const SENSITIVE_KEY_SUFFIX_RE =
  /(^|_)(email|e_mail|phone|phone_number|mobile|ssn|password|passwd|secret|token|api_key|apikey|private_key|session_id|recovery_code|backup_code|birth_date|birthdate|date_of_birth|national_id|personal_identifier|client_identifier|payment_reference|card_number|cvv|cvc|iban|account_number|authorization|cookie|signature|ip_address)($|_)/i

const EMAIL_RE = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi
const PHONE_RE = /(?<!\w)(?:\+?\d[\d\s().-]{7,18}\d)(?!\w)/g
const BEARER_RE = /\bBearer\s+[A-Za-z0-9._~+/=-]{10,}/gi
const DB_URL_RE = /\bpostgres(?:ql)?:\/\/[^\s"'<>]+/gi
const PRIVATE_KEY_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g
const CARD_DIGIT_RE = /(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g

const MAX_MASK_DEPTH = 12
const MAX_MASK_NODES = 2000
const MAX_STRING_LENGTH = 4096
const MAX_CUSTOM_PATHS = 50
const MAX_PATH_LENGTH = 200
const CUSTOM_PATH_RE = /^\/(?:[A-Za-z0-9_.-]+|\*)(?:\/(?:[A-Za-z0-9_.-]+|\*))*$/

export interface MaskOptions {
  customPaths?: string[]
  maxDepth?: number
  maxNodes?: number
}

export function normalizeFieldKey(key: string): string {
  return key
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .replace(/[-\s]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toLowerCase()
}

export function isSensitiveKey(key: string): boolean {
  const normalized = normalizeFieldKey(key)
  if (!normalized) return false
  if (SENSITIVE_KEY_EXACT.has(normalized)) return true
  return SENSITIVE_KEY_SUFFIX_RE.test(normalized)
}

export function validateMaskPaths(input: unknown): { ok: true; paths: string[] } | { ok: false; reason: string } {
  if (!Array.isArray(input)) {
    return { ok: false, reason: 'mask_paths_must_be_array' }
  }
  if (input.length > MAX_CUSTOM_PATHS) {
    return { ok: false, reason: 'too_many_mask_paths' }
  }
  const seen = new Set<string>()
  const paths: string[] = []
  for (const item of input) {
    if (typeof item !== 'string') {
      return { ok: false, reason: 'invalid_mask_path' }
    }
    const trimmed = item.trim()
    if (!trimmed || trimmed.length > MAX_PATH_LENGTH || !CUSTOM_PATH_RE.test(trimmed)) {
      return { ok: false, reason: 'invalid_mask_path' }
    }
    if (!seen.has(trimmed)) {
      seen.add(trimmed)
      paths.push(trimmed)
    }
  }
  return { ok: true, paths }
}

function parseCustomPath(path: string): string[] {
  return path.slice(1).split('/')
}

function matchesCustomPath(currentSegments: string[], compiledPaths: string[][]): boolean {
  for (const pattern of compiledPaths) {
    if (pattern.length !== currentSegments.length) continue
    let matched = true
    for (let i = 0; i < pattern.length; i += 1) {
      if (pattern[i] !== '*' && pattern[i] !== currentSegments[i]) {
        matched = false
        break
      }
    }
    if (matched) return true
  }
  return false
}

function luhnLikeCard(match: string): boolean {
  const digits = match.replace(/\D/g, '')
  if (digits.length < 13 || digits.length > 19) return false
  let sum = 0
  let double = false
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48
    if (double) {
      d *= 2
      if (d > 9) d -= 9
    }
    sum += d
    double = !double
  }
  return sum % 10 === 0
}

export function redactFreeText(text: string): string {
  const bounded = text.length > MAX_STRING_LENGTH ? `${text.slice(0, MAX_STRING_LENGTH)}[TRUNCATED]` : text
  return bounded
    .replace(PRIVATE_KEY_RE, '[REDACTED_PRIVATE_KEY]')
    .replace(DB_URL_RE, '[REDACTED_URL]')
    .replace(BEARER_RE, 'Bearer [REDACTED_TOKEN]')
    .replace(EMAIL_RE, '[REDACTED_EMAIL]')
    .replace(CARD_DIGIT_RE, (candidate) => (luhnLikeCard(candidate) ? '[REDACTED_CARD]' : candidate))
    .replace(PHONE_RE, (candidate) => {
      const digits = candidate.replace(/\D/g, '')
      return digits.length >= 9 && digits.length <= 15 ? '[REDACTED_PHONE]' : candidate
    })
}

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

export function maskForLogOrAi(value: unknown, options: MaskOptions = {}): unknown {
  const compiledPaths = (options.customPaths ?? [])
    .filter((p) => CUSTOM_PATH_RE.test(p))
    .map(parseCustomPath)
  const state = {
    nodes: 0,
    maxDepth: options.maxDepth ?? MAX_MASK_DEPTH,
    maxNodes: options.maxNodes ?? MAX_MASK_NODES,
    compiledPaths,
  }
  return maskNode(value, 0, [], new WeakSet<object>(), state)
}

interface MaskState {
  nodes: number
  maxDepth: number
  maxNodes: number
  compiledPaths: string[][]
}

function maskNode(
  value: unknown,
  depth: number,
  segments: string[],
  seen: WeakSet<object>,
  state: MaskState,
): unknown {
  state.nodes += 1
  if (state.nodes > state.maxNodes) {
    return '[TRUNCATED_SIZE]'
  }
  if (depth > state.maxDepth) {
    return '[TRUNCATED_DEPTH]'
  }
  if (typeof value === 'string') {
    return redactFreeText(value)
  }
  if (value === null || typeof value !== 'object') {
    return value
  }
  if (seen.has(value)) {
    return '[CIRCULAR]'
  }
  seen.add(value)

  try {
    if (Array.isArray(value)) {
      return value.map((item, idx) => {
        const nextSegments = [...segments, String(idx)]
        if (matchesCustomPath(nextSegments, state.compiledPaths)) {
          return '[REDACTED]'
        }
        return maskNode(item, depth + 1, nextSegments, seen, state)
      })
    }

    const output: Record<string, unknown> = {}
    for (const [key, entry] of Object.entries(value)) {
      const nextSegments = [...segments, key]
      if (isSensitiveKey(key) || matchesCustomPath(nextSegments, state.compiledPaths)) {
        output[key] = '[REDACTED]'
      } else {
        output[key] = maskNode(entry, depth + 1, nextSegments, seen, state)
      }
    }
    return output
  } finally {
    seen.delete(value)
  }
}

export function collectSensitiveValues(value: unknown, customPaths: string[] = []): string[] {
  const compiledPaths = customPaths.filter((p) => CUSTOM_PATH_RE.test(p)).map(parseCustomPath)
  const found = new Set<string>()
  const seen = new WeakSet<object>()
  const walk = (node: unknown, depth: number, segments: string[], forceSensitive: boolean) => {
    if (depth > MAX_MASK_DEPTH) return
    if (typeof node === 'string') {
      if (forceSensitive && node.length >= 6) {
        found.add(node)
      }
      return
    }
    if (!node || typeof node !== 'object' || seen.has(node)) return
    seen.add(node)
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        const next = [...segments, String(i)]
        walk(node[i], depth + 1, next, forceSensitive || matchesCustomPath(next, compiledPaths))
      }
      return
    }
    for (const [key, entry] of Object.entries(node)) {
      const next = [...segments, key]
      const sensitive = forceSensitive || isSensitiveKey(key) || matchesCustomPath(next, compiledPaths)
      walk(entry, depth + 1, next, sensitive)
    }
  }
  walk(value, 0, [], false)
  return Array.from(found)
}
