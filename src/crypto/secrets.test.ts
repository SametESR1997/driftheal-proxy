import assert from 'node:assert/strict'
import { createCipheriv, randomBytes } from 'node:crypto'
import { describe, it } from 'node:test'
import { defaultMetrics } from '../observability/metrics.ts'
import {
  decryptSecret,
  decryptSecretWithKeyRing,
  encryptSecret,
  generateMasterKey,
  hashPassword,
  isLegacyV1Secret,
  isSecretEncryptedWithKey,
  parseMasterKey,
  verifyPassword,
  type SecretContext,
} from './secrets.ts'

function encryptLegacyV1ForTest(plaintext: string, key: Buffer): string {
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()])
  const tag = cipher.getAuthTag()
  return ['v1', iv.toString('base64url'), tag.toString('base64url'), ct.toString('base64url')].join(':')
}

describe('secrets crypto', () => {
  const ctxA: SecretContext = { scope: 'endpoint', id: 'ep-a', ownerId: 'owner-1', purpose: 'auth_config' }
  const ctxB: SecretContext = { scope: 'endpoint', id: 'ep-b', ownerId: 'owner-1', purpose: 'auth_config' }
  const ctxOwner2: SecretContext = { scope: 'endpoint', id: 'ep-a', ownerId: 'owner-2', purpose: 'auth_config' }
  const ctxTarget: SecretContext = { scope: 'endpoint', id: 'ep-a', ownerId: 'owner-1', purpose: 'target_secret' }
  const ctxTotpActive: SecretContext = { scope: 'user', id: 'owner-1', ownerId: 'owner-1', purpose: 'totp_active' }
  const ctxTotpPending: SecretContext = { scope: 'user', id: 'owner-1', ownerId: 'owner-1', purpose: 'totp_pending' }

  it('encrypts and decrypts secrets with v2 AES-256-GCM AAD and detects tampering', () => {
    const key = generateMasterKey()
    const encrypted = encryptSecret('whsec_super_secret', key, ctxA)
    assert.ok(encrypted.startsWith('v2:'))
    assert.ok(!encrypted.includes('whsec_super_secret'))
    assert.equal(decryptSecret(encrypted, key, ctxA), 'whsec_super_secret')
    assert.equal(isSecretEncryptedWithKey(encrypted, key, ctxA), true)

    const tampered = `${encrypted.slice(0, -1)}${encrypted.endsWith('A') ? 'B' : 'A'}`
    assert.throws(() => decryptSecret(tampered, key, ctxA))
  })

  it('rejects cross-endpoint, cross-owner, and cross-purpose ciphertext substitution', () => {
    const key = generateMasterKey()
    const encryptedAuth = encryptSecret('auth-a', key, ctxA)
    assert.throws(() => decryptSecret(encryptedAuth, key, ctxB))
    assert.throws(() => decryptSecret(encryptedAuth, key, ctxOwner2))
    assert.throws(() => decryptSecret(encryptedAuth, key, ctxTarget))
    assert.throws(() => decryptSecret(encryptedAuth, key, ctxTotpActive))
    assert.equal(isSecretEncryptedWithKey(encryptedAuth, key, ctxB), false)

    const encryptedPendingTotp = encryptSecret('SEED', key, ctxTotpPending)
    assert.throws(() => decryptSecret(encryptedPendingTotp, key, ctxTotpActive))
    assert.equal(decryptSecret(encryptedPendingTotp, key, ctxTotpPending), 'SEED')
  })

  it('supports controlled v1 fallback with metrics and rejects v1 when disallowed', () => {
    defaultMetrics.reset()
    const key = generateMasterKey()
    const legacy = encryptLegacyV1ForTest('legacy-secret', key)
    assert.equal(isLegacyV1Secret(legacy), true)
    assert.equal(isSecretEncryptedWithKey(legacy, key, ctxA), false)
    assert.throws(() => decryptSecret(legacy, key, ctxA, { allowV1Fallback: false }))
    assert.equal(decryptSecret(legacy, key, ctxA), 'legacy-secret')
    assert.equal(defaultMetrics.getCounter('driftheal_secret_v1_fallback_total', { outcome: 'auth_config' }), 1)
  })

  it('decrypts endpoint secrets with previous master keys during rotation', () => {
    const oldKey = generateMasterKey()
    const newKey = generateMasterKey()
    const wrongKey = generateMasterKey()
    const encryptedWithOld = encryptSecret('shpss_rotated', oldKey, ctxA)

    assert.throws(() => decryptSecret(encryptedWithOld, newKey, ctxA))
    assert.equal(decryptSecretWithKeyRing(encryptedWithOld, newKey, ctxA, [oldKey]), 'shpss_rotated')
    assert.throws(() => decryptSecretWithKeyRing(encryptedWithOld, newKey, ctxB, [oldKey]))
    assert.throws(() => decryptSecretWithKeyRing(encryptedWithOld, wrongKey, ctxA, [newKey]))
  })

  it('parses hex and base64 32-byte master keys', () => {
    const raw = generateMasterKey()
    assert.deepEqual(parseMasterKey(raw.toString('hex')), raw)
    assert.deepEqual(parseMasterKey(raw.toString('base64')), raw)
    assert.throws(() => parseMasterKey('short'))
  })

  it('hashes and verifies passwords with scrypt', async () => {
    const hash = await hashPassword('CorrectHorseBattery!')
    assert.ok(!hash.includes('CorrectHorseBattery!'))
    assert.equal(await verifyPassword('CorrectHorseBattery!', hash), true)
    assert.equal(await verifyPassword('wrong-password', hash), false)
  })
})
