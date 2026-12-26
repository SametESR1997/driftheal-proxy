import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  decryptSecret,
  decryptSecretWithKeyRing,
  encryptSecret,
  generateMasterKey,
  hashPassword,
  parseMasterKey,
  verifyPassword,
} from './secrets.ts'

describe('secrets crypto', () => {
  it('encrypts and decrypts secrets with AES-256-GCM and detects tampering', () => {
    const key = generateMasterKey()
    const encrypted = encryptSecret('whsec_super_secret', key)
    assert.ok(!encrypted.includes('whsec_super_secret'))
    assert.equal(decryptSecret(encrypted, key), 'whsec_super_secret')

    const tampered = `${encrypted.slice(0, -1)}${encrypted.endsWith('A') ? 'B' : 'A'}`
    assert.throws(() => decryptSecret(tampered, key))
  })

  it('decrypts endpoint secrets with previous master keys during rotation', () => {
    const oldKey = generateMasterKey()
    const newKey = generateMasterKey()
    const wrongKey = generateMasterKey()
    const encryptedWithOld = encryptSecret('shpss_rotated', oldKey)

    assert.throws(() => decryptSecret(encryptedWithOld, newKey))
    assert.equal(decryptSecretWithKeyRing(encryptedWithOld, newKey, [oldKey]), 'shpss_rotated')
    assert.throws(() => decryptSecretWithKeyRing(encryptedWithOld, wrongKey, [newKey]))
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
