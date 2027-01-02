import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  scrypt,
  timingSafeEqual,
} from 'node:crypto'
import { defaultMetrics } from '../observability/metrics.ts'

const LEGACY_ENCRYPTION_VERSION = 'v1'
const ENCRYPTION_VERSION = 'v2'
const IV_BYTES = 12
const AUTH_TAG_BYTES = 16
const KEY_BYTES = 32
const SCRYPT_KEY_BYTES = 64

export type SecretContext =
  | { scope: 'endpoint'; id: string; ownerId: string; purpose: 'auth_config' | 'target_secret' }
  | { scope: 'user'; id: string; ownerId: string; purpose: 'totp_active' | 'totp_pending' }

export interface DecryptSecretOptions {
  allowV1Fallback?: boolean
  recordFallbackMetric?: boolean
}

function secretKeyFingerprint(key: Buffer): string {
  if (key.length !== KEY_BYTES) {
    throw new Error('Invalid master key length')
  }
  return sha256Hex(key).slice(0, 8)
}

function encodeSecretAad(context: SecretContext): Buffer {
  if (!context || !context.id || !context.ownerId || !context.scope || !context.purpose) {
    throw new Error('Invalid secret AAD context')
  }
  return Buffer.from(
    `driftheal:${ENCRYPTION_VERSION}|${context.scope}:${context.id}|owner:${context.ownerId}|${context.purpose}`,
    'utf8',
  )
}

export function isLegacyV1Secret(encoded: string): boolean {
  const parts = encoded.split(':')
  return parts.length === 4 && parts[0] === LEGACY_ENCRYPTION_VERSION
}

export function parseMasterKey(raw?: string): Buffer {
  if (!raw) {
    throw new Error('DRIFTHEAL_MASTER_KEY is required')
  }
  const trimmed = raw.trim()
  if (/^[0-9a-f]{64}$/i.test(trimmed)) {
    return Buffer.from(trimmed, 'hex')
  }
  const decoded = Buffer.from(trimmed, 'base64')
  if (decoded.length === KEY_BYTES) {
    return decoded
  }
  throw new Error('DRIFTHEAL_MASTER_KEY must be 32 bytes (64 hex chars or base64)')
}

export function generateMasterKey(): Buffer {
  return randomBytes(KEY_BYTES)
}

export function encryptSecret(plaintext: string, masterKey: Buffer, context: SecretContext): string {
  if (masterKey.length !== KEY_BYTES) {
    throw new Error('Invalid master key length')
  }
  const aad = encodeSecretAad(context)
  const iv = randomBytes(IV_BYTES)
  const cipher = createCipheriv('aes-256-gcm', masterKey, iv)
  cipher.setAAD(aad)
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()])
  const authTag = cipher.getAuthTag()
  return [
    ENCRYPTION_VERSION,
    secretKeyFingerprint(masterKey),
    iv.toString('base64url'),
    authTag.toString('base64url'),
    ciphertext.toString('base64url'),
  ].join(':')
}

function decryptLegacyV1Secret(encoded: string, masterKey: Buffer): string {
  const parts = encoded.split(':')
  if (parts.length !== 4 || parts[0] !== LEGACY_ENCRYPTION_VERSION) {
    throw new Error('Invalid encrypted secret format')
  }
  const iv = Buffer.from(parts[1], 'base64url')
  const authTag = Buffer.from(parts[2], 'base64url')
  const ciphertext = Buffer.from(parts[3], 'base64url')
  if (iv.length !== IV_BYTES || authTag.length !== AUTH_TAG_BYTES) {
    throw new Error('Invalid encrypted secret parameters')
  }
  const decipher = createDecipheriv('aes-256-gcm', masterKey, iv)
  decipher.setAuthTag(authTag)
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8')
}

export function decryptSecret(
  encoded: string,
  masterKey: Buffer,
  context: SecretContext,
  options?: DecryptSecretOptions,
): string {
  if (masterKey.length !== KEY_BYTES) {
    throw new Error('Invalid master key length')
  }
  const aad = encodeSecretAad(context)
  const parts = encoded.split(':')
  if (parts.length === 5 && parts[0] === ENCRYPTION_VERSION) {
    const [, fp, ivRaw, tagRaw, cipherRaw] = parts
    if (secretKeyFingerprint(masterKey) !== fp) {
      throw new Error('Encrypted secret key mismatch')
    }
    const iv = Buffer.from(ivRaw, 'base64url')
    const authTag = Buffer.from(tagRaw, 'base64url')
    const ciphertext = Buffer.from(cipherRaw, 'base64url')
    if (iv.length !== IV_BYTES || authTag.length !== AUTH_TAG_BYTES) {
      throw new Error('Invalid encrypted secret parameters')
    }
    const decipher = createDecipheriv('aes-256-gcm', masterKey, iv)
    decipher.setAAD(aad)
    decipher.setAuthTag(authTag)
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8')
  }
  if (parts.length === 4 && parts[0] === LEGACY_ENCRYPTION_VERSION) {
    if (options?.allowV1Fallback === false) {
      throw new Error('Legacy v1 secret envelope is not allowed')
    }
    const plaintext = decryptLegacyV1Secret(encoded, masterKey)
    if (options?.recordFallbackMetric !== false) {
      defaultMetrics.incCounter('driftheal_secret_v1_fallback_total', { outcome: context.purpose })
    }
    return plaintext
  }
  throw new Error('Invalid encrypted secret format')
}

export function decryptSecretWithKeyRing(
  encoded: string,
  masterKey: Buffer,
  context: SecretContext,
  previousKeys: Buffer[] = [],
  options?: DecryptSecretOptions,
): string {
  if (masterKey.length !== KEY_BYTES) {
    throw new Error('Invalid master key length')
  }
  const keys = [masterKey, ...previousKeys]
  const parts = encoded.split(':')
  if (parts.length === 5 && parts[0] === ENCRYPTION_VERSION) {
    const fp = parts[1]
    const matching = keys.filter((key) => secretKeyFingerprint(key) === fp)
    if (matching.length === 0) {
      throw new Error('Encrypted secret key not found')
    }
    let lastError: unknown
    for (const key of matching) {
      try {
        return decryptSecret(encoded, key, context, { allowV1Fallback: false })
      } catch (err) {
        lastError = err
      }
    }
    throw lastError instanceof Error ? lastError : new Error('Secret decryption failed')
  }
  if (parts.length === 4 && parts[0] === LEGACY_ENCRYPTION_VERSION) {
    if (options?.allowV1Fallback === false) {
      throw new Error('Legacy v1 secret envelope is not allowed')
    }
    let lastError: unknown
    for (const key of keys) {
      try {
        const plaintext = decryptLegacyV1Secret(encoded, key)
        if (options?.recordFallbackMetric !== false) {
          defaultMetrics.incCounter('driftheal_secret_v1_fallback_total', { outcome: context.purpose })
        }
        return plaintext
      } catch (err) {
        lastError = err
      }
    }
    throw lastError instanceof Error ? lastError : new Error('Secret decryption failed')
  }
  throw new Error('Invalid encrypted secret format')
}

export function isSecretEncryptedWithKey(
  encoded: string,
  key: Buffer,
  context: SecretContext,
): boolean {
  try {
    decryptSecret(encoded, key, context, { allowV1Fallback: false })
    return true
  } catch {
    return false
  }
}

export function sha256Hex(value: string | Uint8Array): string {
  return createHash('sha256').update(value).digest('hex')
}

export function generateSessionToken(): string {
  return randomBytes(32).toString('base64url')
}

export function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16)
  return new Promise((resolve, reject) => {
    scrypt(password, salt, SCRYPT_KEY_BYTES, (err, derived) => {
      if (err) {
        reject(err)
        return
      }
      resolve(`${salt.toString('base64url')}:${derived.toString('base64url')}`)
    })
  })
}

export function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  const parts = storedHash.split(':')
  if (parts.length !== 2) {
    return Promise.resolve(false)
  }
  const salt = Buffer.from(parts[0], 'base64url')
  const expected = Buffer.from(parts[1], 'base64url')
  if (salt.length === 0 || expected.length !== SCRYPT_KEY_BYTES) {
    return Promise.resolve(false)
  }
  return new Promise((resolve, reject) => {
    scrypt(password, salt, SCRYPT_KEY_BYTES, (err, derived) => {
      if (err) {
        reject(err)
        return
      }
      resolve(timingSafeEqual(derived, expected))
    })
  })
}
