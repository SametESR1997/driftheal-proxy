import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  createPayloadKeyRing,
  decryptPayloadBytes,
  decryptPayloadJson,
  encryptPayloadBytes,
  encryptPayloadJson,
  isEncryptedWithActiveKey,
  parsePreviousMasterKeys,
} from './payload.ts'
import { generateMasterKey } from './secrets.ts'

describe('payload encryption (AES-256-GCM + AAD)', () => {
  it('round-trips bytes and JSON and produces distinct ciphertexts for identical input', () => {
    const keyRing = createPayloadKeyRing(generateMasterKey())
    const aad = { eventId: 'evt-1', ownerId: 'usr-1', kind: 'raw_body' as const }
    const raw = new TextEncoder().encode('{"amount":42,"email":"alice@example.com"}')

    const c1 = encryptPayloadBytes(raw, aad, keyRing)
    const c2 = encryptPayloadBytes(raw, aad, keyRing)
    assert.notEqual(c1, c2)
    assert.ok(c1.startsWith('v2:'))
    assert.ok(!c1.includes('alice@example.com'))
    assert.deepEqual(decryptPayloadBytes(c1, aad, keyRing), raw)
    assert.deepEqual(decryptPayloadBytes(c2, aad, keyRing), raw)

    const jsonAad = { eventId: 'evt-1', ownerId: 'usr-1', kind: 'transformed_body' as const }
    const obj = { id: 'evt-1', totalAmount: 42 }
    const encJson = encryptPayloadJson(obj, jsonAad, keyRing)
    assert.deepEqual(decryptPayloadJson(encJson, jsonAad, keyRing), obj)
  })

  it('rejects tampered ciphertext, wrong key, and wrong AAD context', () => {
    const key = generateMasterKey()
    const wrongKey = generateMasterKey()
    const keyRing = createPayloadKeyRing(key)
    const aad = { eventId: 'evt-1', ownerId: 'usr-1', kind: 'raw_body' as const }
    const raw = new TextEncoder().encode('{"secret":"value"}')

    const enc = encryptPayloadBytes(raw, aad, keyRing)
    const parts = enc.split(':')
    const tamperedBytes = Buffer.from(parts[4], 'base64url')
    tamperedBytes[0] ^= 0xff
    const tampered = [parts[0], parts[1], parts[2], parts[3], tamperedBytes.toString('base64url')].join(':')

    assert.throws(() => decryptPayloadBytes(tampered, aad, keyRing))
    assert.throws(() => decryptPayloadBytes(enc, aad, createPayloadKeyRing(wrongKey)))
    assert.throws(() =>
      decryptPayloadBytes(enc, { ...aad, eventId: 'evt-2' }, keyRing),
    )
    assert.throws(() =>
      decryptPayloadBytes(enc, { ...aad, ownerId: 'usr-2' }, keyRing),
    )
    assert.throws(() =>
      decryptPayloadBytes(enc, { ...aad, kind: 'transformed_body' }, keyRing),
    )
  })

  it('supports zero-downtime key rotation via previous keys', () => {
    const oldKey = generateMasterKey()
    const newKey = generateMasterKey()
    const oldRing = createPayloadKeyRing(oldKey)
    const rotatedRing = createPayloadKeyRing(
      newKey,
      parsePreviousMasterKeys(oldKey.toString('hex')),
    )
    const aad = { eventId: 'evt-rot', ownerId: 'usr-rot', kind: 'raw_body' as const }
    const raw = new TextEncoder().encode('{"rotated":true}')

    const oldEnc = encryptPayloadBytes(raw, aad, oldRing)
    assert.equal(isEncryptedWithActiveKey(oldEnc, rotatedRing), false)
    assert.deepEqual(decryptPayloadBytes(oldEnc, aad, rotatedRing), raw)

    const reEnc = encryptPayloadBytes(decryptPayloadBytes(oldEnc, aad, rotatedRing), aad, rotatedRing)
    assert.equal(isEncryptedWithActiveKey(reEnc, rotatedRing), true)
    assert.deepEqual(decryptPayloadBytes(reEnc, aad, createPayloadKeyRing(newKey)), raw)
  })
})
