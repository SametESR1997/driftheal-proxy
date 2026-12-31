import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
const STEP_SECONDS = 30
const CODE_DIGITS = 6

export function encodeBase32(bytes: Uint8Array): string {
  let bits = 0
  let value = 0
  let output = ''
  for (const byte of bytes) {
    value = (value << 8) | byte
    bits += 8
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31]
  return output
}

export function decodeBase32(value: string): Buffer {
  const normalized = value.toUpperCase().replace(/=+$/, '')
  if (!normalized || !/^[A-Z2-7]+$/.test(normalized)) throw new Error('invalid_totp_secret')
  let bits = 0
  let buffer = 0
  const bytes: number[] = []
  for (const character of normalized) {
    buffer = (buffer << 5) | BASE32_ALPHABET.indexOf(character)
    bits += 5
    if (bits >= 8) {
      bytes.push((buffer >>> (bits - 8)) & 255)
      bits -= 8
    }
  }
  return Buffer.from(bytes)
}

export function generateTotpSecret(): string {
  return encodeBase32(randomBytes(20))
}

function codeAtCounter(secret: string, counter: number): string {
  const counterBytes = Buffer.alloc(8)
  counterBytes.writeBigUInt64BE(BigInt(counter))
  const digest = createHmac('sha1', decodeBase32(secret)).update(counterBytes).digest()
  const offset = digest[digest.length - 1] & 0x0f
  const binary = ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff)
  return String(binary % 10 ** CODE_DIGITS).padStart(CODE_DIGITS, '0')
}

export function matchTotpCounter(secret: string, code: string, nowMs = Date.now()): number | null {
  if (!/^\d{6}$/.test(code)) return null
  const counter = Math.floor(nowMs / 1000 / STEP_SECONDS)
  const candidate = Buffer.from(code)
  for (const delta of [-1, 0, 1]) {
    const candidateCounter = counter + delta
    if (candidateCounter < 0) continue
    const expected = Buffer.from(codeAtCounter(secret, candidateCounter))
    if (candidate.length === expected.length && timingSafeEqual(candidate, expected)) return candidateCounter
  }
  return null
}

export function verifyTotp(secret: string, code: string, nowMs = Date.now()): boolean {
  return matchTotpCounter(secret, code, nowMs) !== null
}

export function totpCodeForTest(secret: string, nowMs: number): string {
  return codeAtCounter(secret, Math.floor(nowMs / 1000 / STEP_SECONDS))
}

export function createTotpUri(secret: string, account: string, issuer = 'DriftHeal Proxy'): string {
  const label = `${issuer}:${account}`
  const params = new URLSearchParams({ secret, issuer, algorithm: 'SHA1', digits: String(CODE_DIGITS), period: String(STEP_SECONDS) })
  return `otpauth://totp/${encodeURIComponent(label)}?${params.toString()}`
}
