import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createTotpUri, decodeBase32, encodeBase32, verifyTotp } from './totp.ts'

describe('TOTP', () => {
  it('round-trips RFC 4648 base32 and matches the RFC 6238 SHA-1 six-digit vector', () => {
    const source = Buffer.from('12345678901234567890')
    const secret = encodeBase32(source)
    assert.equal(decodeBase32(secret).toString(), source.toString())
    assert.equal(verifyTotp(secret, '287082', 59_000), true)
    assert.equal(verifyTotp(secret, '287082', 59_999), true)
    assert.equal(verifyTotp(secret, '287082', 60_000), true)
    assert.equal(verifyTotp(secret, '287082', 89_000), true)
    assert.equal(verifyTotp(secret, '287082', 90_000), false)
    // RFC 6238 +1 step tolerance (counter=0 at t=29s accepts code from counter=1).
    assert.equal(verifyTotp(secret, '287082', 29_000), true)
    assert.equal(verifyTotp(secret, '287082', 120_000), false)
  })

  it('rejects malformed secrets and codes and creates an authenticator URI', () => {
    assert.throws(() => decodeBase32('not valid!'))
    assert.equal(verifyTotp('JBSWY3DPEHPK3PXP', '12345', 0), false)
    assert.equal(verifyTotp('JBSWY3DPEHPK3PXP', '123456', 0), false)
    const uri = new URL(createTotpUri('JBSWY3DPEHPK3PXP', 'owner@example.com'))
    assert.equal(uri.protocol, 'otpauth:')
    assert.equal(uri.searchParams.get('digits'), '6')
    assert.equal(uri.searchParams.get('period'), '30')
    assert.equal(uri.searchParams.get('secret'), 'JBSWY3DPEHPK3PXP')
  })
})
