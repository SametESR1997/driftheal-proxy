const ALLOWED_METADATA_HEADERS = new Set([
  'content-type',
  'content-length',
  'user-agent',
  'x-request-id',
  'x-idempotency-key',
  'webhook-id',
  'x-shopify-topic',
  'x-shopify-shop-domain',
  'x-shopify-webhook-id',
  'x-shopify-api-version',
  'stripe-webhook-attempt',
])

const SENSITIVE_KEY_EXACT = new Set([
  'email',
  'e_mail',
  'eposta',
  'e_posta',
  'phone',
  'phone_number',
  'tel',
  'telephone',
  'telefon',
  'mobile',
  'mobile_number',
  'gsm',
  'cep',
  'first_name',
  'firstname',
  'last_name',
  'lastname',
  'surname',
  'full_name',
  'fullname',
  'given_name',
  'family_name',
  'middle_name',
  'customer_name',
  'cardholder_name',
  'holder_name',
  'account_holder_name',
  'client_name',
  'contact_name',
  'recipient_name',
  'billing_name',
  'shipping_name',
  'user_name',
  'ad',
  'soyad',
  'ad_soyad',
  'isim',
  'city',
  'town',
  'district',
  'neighborhood',
  'mahalle',
  'sehir',
  'il',
  'ilce',
  'adres',
  'address',
  'address1',
  'address2',
  'address_line1',
  'address_line2',
  'address_line_1',
  'address_line_2',
  'street',
  'street_address',
  'home_address',
  'billing_address',
  'shipping_address',
  'zip',
  'zip_code',
  'postal',
  'postal_code',
  'posta_kodu',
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
  'identity_number',
  'citizen_id',
  'tckn',
  'tc',
  'tc_no',
  'tc_kimlik',
  'tc_kimlik_no',
  'kimlik_no',
  'tax_id',
  'passport',
  'passport_number',
  'driver_license',
  'birth_date',
  'birthdate',
  'date_of_birth',
  'dob',
  'customer_birth_date',
  'dogum_tarihi',
  'password',
  'passwd',
  'passcode',
  'sifre',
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

const PERSON_PARENT_KEYS = new Set([
  'customer',
  'customers',
  'user',
  'users',
  'buyer',
  'buyers',
  'recipient',
  'recipients',
  'contact',
  'contacts',
  'billing',
  'billing_details',
  'shipping',
  'shipping_details',
  'person',
  'people',
  'owner',
  'owners',
  'holder',
  'holders',
  'subscriber',
  'subscribers',
  'patient',
  'patients',
  'member',
  'members',
  'client',
  'clients',
  'musteri',
])

const SENSITIVE_KEY_SUFFIX_RE =
  /(^|_)(email|e_mail|eposta|phone|phone_number|telefon|mobile|gsm|first_name|firstname|last_name|lastname|surname|full_name|fullname|given_name|family_name|middle_name|customer_name|cardholder_name|holder_name|account_holder_name|contact_name|recipient_name|billing_name|shipping_name|city|town|district|neighborhood|sehir|ilce|adres|address|address1|address2|address_line1|address_line2|zip_code|postal_code|ssn|tckn|tc_kimlik|tc_no|kimlik_no|identity_number|citizen_id|password|passwd|secret|token|api_key|apikey|private_key|session_id|recovery_code|backup_code|birth_date|birthdate|date_of_birth|national_id|personal_identifier|client_identifier|payment_reference|card_number|cvv|cvc|iban|account_number|authorization|cookie|signature|ip_address)($|_)/i

// Bounded quantifiers prevent O(n^2) catastrophic backtracking on long non-matching inputs.
const EMAIL_RE = /[A-Z0-9._%+-]{1,64}@[A-Z0-9.-]{1,253}\.[A-Z]{2,24}/gi
const PHONE_RE = /(?<!\w)(?:\+?\d[\d\s().-]{7,18}\d)(?!\w)/g
const TCKN_RE = /(?<!\d)[1-9]\d{10}(?!\d)/g
const BEARER_RE = /\bBearer\s+[A-Za-z0-9._~+/=-]{10,2048}/gi
const DB_URL_RE = /\bpostgres(?:ql)?:\/\/[^\s"'<>]{1,512}/gi
const PRIVATE_KEY_RE = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]{0,4096}?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----/g
const IBAN_PREFIX_RE = /\b[A-Z]{2}\s?\d{2}/gi
const CARD_DIGIT_RE = /(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g
const HAS_DIGIT_RE = /\d/

const MAX_MASK_DEPTH = 12
const MAX_MASK_NODES = 2000
const MAX_SENSITIVE_VALUES = 200
const MAX_COLLECT_NODES = 2000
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

export function isValidTckn(value: string): boolean {
  if (!/^[1-9]\d{10}$/.test(value)) return false
  const digits = Array.from(value, (ch) => ch.charCodeAt(0) - 48)
  const oddSum = digits[0] + digits[2] + digits[4] + digits[6] + digits[8]
  const evenSum = digits[1] + digits[3] + digits[5] + digits[7]
  const d10 = (((oddSum * 7 - evenSum) % 10) + 10) % 10
  if (digits[9] !== d10) return false
  const firstTenSum = digits.slice(0, 10).reduce((sum, d) => sum + d, 0)
  return digits[10] === firstTenSum % 10
}

function isSensitiveKeyWithContext(key: string, parentKey?: string): boolean {
  if (isSensitiveKey(key)) return true
  const normalized = normalizeFieldKey(key)
  if (normalized === 'name' && parentKey && PERSON_PARENT_KEYS.has(normalizeFieldKey(parentKey))) {
    return true
  }
  return false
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

function isValidIban(match: string): boolean {
  const compact = match.replace(/[\s-]/g, '').toUpperCase()
  if (compact.length < 15 || compact.length > 34 || !/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(compact)) {
    return false
  }
  const rearranged = `${compact.slice(4)}${compact.slice(0, 4)}`
  let remainder = 0
  for (const char of rearranged) {
    const value = char >= 'A' && char <= 'Z' ? String(char.charCodeAt(0) - 55) : char
    for (const digit of value) {
      remainder = (remainder * 10 + Number(digit)) % 97
    }
  }
  return remainder === 1
}

function redactInlineIbans(text: string): string {
  let output = ''
  let cursor = 0
  for (const prefix of text.matchAll(IBAN_PREFIX_RE)) {
    const start = prefix.index ?? 0
    if (start < cursor) continue
    let compact = prefix[0].replace(/[\s-]/g, '').toUpperCase()
    let scanAt = start + prefix[0].length
    let validEnd = -1
    while (compact.length < 34 && scanAt < text.length) {
      if (/[\s-]/.test(text[scanAt])) scanAt += 1
      const char = text[scanAt]
      if (!char || !/[A-Z0-9]/i.test(char)) break
      compact += char.toUpperCase()
      scanAt += 1
      if (compact.length >= 15 && isValidIban(compact)) validEnd = scanAt
    }
    if (validEnd >= 0) {
      output += `${text.slice(cursor, start)}[REDACTED_IBAN]`
      cursor = validEnd
    }
  }
  return cursor > 0 ? output + text.slice(cursor) : text
}

export function redactFreeText(text: string): string {
  let redacted = text.length > MAX_STRING_LENGTH ? `${text.slice(0, MAX_STRING_LENGTH)}[TRUNCATED]` : text
  if (redacted.includes('PRIVATE KEY')) {
    redacted = redacted.replace(PRIVATE_KEY_RE, '[REDACTED_PRIVATE_KEY]')
  }
  if (redacted.includes('://')) {
    redacted = redacted.replace(DB_URL_RE, '[REDACTED_URL]')
  }
  if (redacted.length >= 17 && /bearer/i.test(redacted)) {
    redacted = redacted.replace(BEARER_RE, 'Bearer [REDACTED_TOKEN]')
  }
  if (redacted.includes('@')) {
    redacted = redacted.replace(EMAIL_RE, '[REDACTED_EMAIL]')
  }
  if (redacted.length >= 9 && HAS_DIGIT_RE.test(redacted)) {
    redacted = redacted
      .replace(CARD_DIGIT_RE, (candidate) => (luhnLikeCard(candidate) ? '[REDACTED_CARD]' : candidate))
      .replace(TCKN_RE, (candidate) => (isValidTckn(candidate) ? '[REDACTED_TCKN]' : candidate))
      .replace(PHONE_RE, (candidate) => {
        const digits = candidate.replace(/\D/g, '')
        return digits.length >= 9 && digits.length <= 15 ? '[REDACTED_PHONE]' : candidate
      })
    if (redacted.length >= 15) {
      redacted = redactInlineIbans(redacted)
    }
  }
  return redacted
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
  return maskNode(value, 0, [], undefined, new WeakSet<object>(), state)
}

interface MaskState {
  nodes: number
  maxDepth: number
  maxNodes: number
  compiledPaths: string[][]
}

function setSafeOutputKey(output: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(output, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  })
}

function maskNode(
  value: unknown,
  depth: number,
  segments: string[],
  parentKey: string | undefined,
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
  if (typeof value === 'number' && Number.isSafeInteger(value) && value > 0) {
    const asText = String(value)
    if (isValidTckn(asText)) {
      return '[REDACTED_TCKN]'
    }
    if (asText.length >= 13 && asText.length <= 16 && luhnLikeCard(asText)) {
      return '[REDACTED_CARD]'
    }
    return value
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
        // Preserve the enclosing object key so e.g. customers[0].name is still masked.
        return maskNode(item, depth + 1, nextSegments, parentKey, seen, state)
      })
    }

    const output: Record<string, unknown> = {}
    for (const [key, entry] of Object.entries(value)) {
      const nextSegments = [...segments, key]
      const redactedKey = redactFreeText(key)
      const outKey =
        redactedKey !== key && Object.hasOwn(output, redactedKey)
          ? `${redactedKey}_${state.nodes}`
          : redactedKey
      if (
        isSensitiveKeyWithContext(key, parentKey) ||
        matchesCustomPath(nextSegments, state.compiledPaths)
      ) {
        setSafeOutputKey(output, outKey, '[REDACTED]')
      } else {
        setSafeOutputKey(output, outKey, maskNode(entry, depth + 1, nextSegments, key, seen, state))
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
  let visited = 0
  const walk = (
    node: unknown,
    depth: number,
    segments: string[],
    parentKey: string | undefined,
    forceSensitive: boolean,
  ) => {
    if (depth > MAX_MASK_DEPTH || visited >= MAX_COLLECT_NODES || found.size >= MAX_SENSITIVE_VALUES) return
    visited += 1
    if (typeof node === 'string') {
      if (forceSensitive && node.length >= 6) {
        found.add(node)
      }
      return
    }
    if (typeof node === 'number' && Number.isFinite(node)) {
      const asText = String(node)
      if ((forceSensitive && asText.length >= 6) || isValidTckn(asText) || (Number.isSafeInteger(node) && node > 0 && asText.length >= 13 && asText.length <= 16 && luhnLikeCard(asText))) {
        found.add(asText)
      }
      return
    }
    if (!node || typeof node !== 'object' || seen.has(node)) return
    seen.add(node)
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        if (visited >= MAX_COLLECT_NODES || found.size >= MAX_SENSITIVE_VALUES) break
        const next = [...segments, String(i)]
        walk(node[i], depth + 1, next, parentKey, forceSensitive || matchesCustomPath(next, compiledPaths))
      }
      return
    }
    for (const [key, entry] of Object.entries(node)) {
      if (visited >= MAX_COLLECT_NODES || found.size >= MAX_SENSITIVE_VALUES) break
      const next = [...segments, key]
      const sensitive =
        forceSensitive ||
        isSensitiveKeyWithContext(key, parentKey) ||
        matchesCustomPath(next, compiledPaths)
      walk(entry, depth + 1, next, key, sensitive)
    }
  }
  walk(value, 0, [], undefined, false)
  return Array.from(found)
}
