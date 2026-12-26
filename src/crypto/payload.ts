import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { sha256Hex } from './secrets.ts'

export type PayloadKind = 'raw_body' | 'transformed_body'

export interface PayloadAad {
  eventId: string
  ownerId: string
  kind: PayloadKind
}

export interface PayloadKeyRing {
  activeKey: Buffer
  previousKeys?: Buffer[]
}

const ENVELOPE_VERSION = 'v2'
const IV_BYTES = 12
const KEY_BYTES = 32
const AUTH_TAG_BYTES = 16

function assertValidKey(key: Buffer): void {
  if (key.length !== KEY_BYTES) {
    throw new Error('Invalid master key length')
  }
}

export function keyFingerprint(key: Buffer): string {
  assertValidKey(key)
  return sha256Hex(key).slice(0, 8)
}

function encodeAad(aad: PayloadAad): Buffer {
  if (!aad.eventId || !aad.ownerId) {
    throw new Error('Invalid payload AAD context')
  }
  return Buffer.from(`driftheal:${ENVELOPE_VERSION}|${aad.eventId}|${aad.ownerId}|${aad.kind}`, 'utf8')
}

export function parsePreviousMasterKeys(raw?: string): Buffer[] {
  if (!raw || !raw.trim()) return []
  return raw
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean)
    .map((entry) => {
      if (/^[0-9a-f]{64}$/i.test(entry)) {
        return Buffer.from(entry, 'hex')
      }
      const decoded = Buffer.from(entry, 'base64')
      if (decoded.length === KEY_BYTES) {
        return decoded
      }
      throw new Error('Invalid key in DRIFTHEAL_PREVIOUS_MASTER_KEYS')
    })
}

export function createPayloadKeyRing(
  activeKey: Buffer,
  previousKeys: Buffer[] = [],
): PayloadKeyRing {
  assertValidKey(activeKey)
  for (const key of previousKeys) {
    assertValidKey(key)
  }
  return { activeKey, previousKeys }
}

export function encryptPayloadBytes(
  plaintext: Uint8Array,
  aad: PayloadAad,
  keyRing: PayloadKeyRing,
): string {
  assertValidKey(keyRing.activeKey)
  const iv = randomBytes(IV_BYTES)
  const cipher = createCipheriv('aes-256-gcm', keyRing.activeKey, iv)
  cipher.setAAD(encodeAad(aad))
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const authTag = cipher.getAuthTag()
  const fp = keyFingerprint(keyRing.activeKey)
  return [
    ENVELOPE_VERSION,
    fp,
    iv.toString('base64url'),
    authTag.toString('base64url'),
    ciphertext.toString('base64url'),
  ].join(':')
}

export function decryptPayloadBytes(
  encoded: string,
  aad: PayloadAad,
  keyRing: PayloadKeyRing,
): Uint8Array {
  assertValidKey(keyRing.activeKey)
  const parts = encoded.split(':')
  if (parts.length !== 5 || parts[0] !== ENVELOPE_VERSION) {
    throw new Error('Invalid encrypted payload format')
  }
  const [, fp, ivRaw, tagRaw, cipherRaw] = parts
  const iv = Buffer.from(ivRaw, 'base64url')
  const authTag = Buffer.from(tagRaw, 'base64url')
  const ciphertext = Buffer.from(cipherRaw, 'base64url')
  if (iv.length !== IV_BYTES || authTag.length !== AUTH_TAG_BYTES) {
    throw new Error('Invalid encrypted payload parameters')
  }

  const allKeys = [keyRing.activeKey, ...(keyRing.previousKeys ?? [])]
  const matching = allKeys.filter((k) => keyFingerprint(k) === fp)
  if (matching.length === 0) {
    throw new Error('Encrypted payload key not found')
  }

  const aadBuffer = encodeAad(aad)
  let lastError: unknown
  for (const key of matching) {
    try {
      const decipher = createDecipheriv('aes-256-gcm', key, iv)
      decipher.setAAD(aadBuffer)
      decipher.setAuthTag(authTag)
      const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()])
      return new Uint8Array(plaintext)
    } catch (err) {
      lastError = err
    }
  }
  throw lastError instanceof Error ? lastError : new Error('Payload decryption failed')
}

export function encryptPayloadJson(
  value: unknown,
  aad: PayloadAad,
  keyRing: PayloadKeyRing,
): string {
  const bytes = new TextEncoder().encode(JSON.stringify(value))
  return encryptPayloadBytes(bytes, aad, keyRing)
}

export function decryptPayloadJson(
  encoded: string,
  aad: PayloadAad,
  keyRing: PayloadKeyRing,
): unknown {
  const bytes = decryptPayloadBytes(encoded, aad, keyRing)
  const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
  return JSON.parse(text)
}

export function isEncryptedWithActiveKey(encoded: string, keyRing: PayloadKeyRing): boolean {
  const parts = encoded.split(':')
  return parts.length === 5 && parts[0] === ENVELOPE_VERSION && parts[1] === keyFingerprint(keyRing.activeKey)
}
