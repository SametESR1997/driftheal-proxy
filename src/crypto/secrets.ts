import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  scrypt,
  timingSafeEqual,
} from 'node:crypto'

const ENCRYPTION_VERSION = 'v1'
const IV_BYTES = 12
const KEY_BYTES = 32
const SCRYPT_KEY_BYTES = 64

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

export function encryptSecret(plaintext: string, masterKey: Buffer): string {
  if (masterKey.length !== KEY_BYTES) {
    throw new Error('Invalid master key length')
  }
  const iv = randomBytes(IV_BYTES)
  const cipher = createCipheriv('aes-256-gcm', masterKey, iv)
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()])
  const authTag = cipher.getAuthTag()
  return [
    ENCRYPTION_VERSION,
    iv.toString('base64url'),
    authTag.toString('base64url'),
    ciphertext.toString('base64url'),
  ].join(':')
}

export function decryptSecret(encoded: string, masterKey: Buffer): string {
  if (masterKey.length !== KEY_BYTES) {
    throw new Error('Invalid master key length')
  }
  const parts = encoded.split(':')
  if (parts.length !== 4 || parts[0] !== ENCRYPTION_VERSION) {
    throw new Error('Invalid encrypted secret format')
  }
  const iv = Buffer.from(parts[1], 'base64url')
  const authTag = Buffer.from(parts[2], 'base64url')
  const ciphertext = Buffer.from(parts[3], 'base64url')
  const decipher = createDecipheriv('aes-256-gcm', masterKey, iv)
  decipher.setAuthTag(authTag)
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8')
}

export function decryptSecretWithKeyRing(
  encoded: string,
  masterKey: Buffer,
  previousKeys: Buffer[] = [],
): string {
  const keys = [masterKey, ...previousKeys]
  let lastError: unknown
  for (const key of keys) {
    try {
      return decryptSecret(encoded, key)
    } catch (err) {
      lastError = err
    }
  }
  throw lastError instanceof Error ? lastError : new Error('Secret decryption failed')
}

export function isSecretEncryptedWithKey(encoded: string, key: Buffer): boolean {
  try {
    decryptSecret(encoded, key)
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
