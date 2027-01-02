import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  collectSensitiveValues,
  isValidTckn,
  maskForLogOrAi,
  normalizeFieldKey,
  redactFreeText,
  validateMaskPaths,
} from './mask.ts'

describe('AI and log PII masking', () => {
  it('normalizes camelCase, PascalCase, snake_case, and kebab-case keys', () => {
    assert.equal(normalizeFieldKey('customerBirthDate'), 'customer_birth_date')
    assert.equal(normalizeFieldKey('CustomerBirthDate'), 'customer_birth_date')
    assert.equal(normalizeFieldKey('access-token'), 'access_token')
    assert.equal(normalizeFieldKey('client_identifier'), 'client_identifier')
    assert.equal(normalizeFieldKey('paymentReference'), 'payment_reference')
  })

  it('masks sensitive keys across nested objects and arrays while keeping generic technical fields', () => {
    const input = {
      id: 'ord_123',
      order_id: 'o_999',
      product_name: 'Widget Pro',
      account_tier: 'enterprise',
      customerBirthDate: '1990-01-01',
      ClientIdentifier: 'CID-778899',
      'national-id': '12345678901',
      accessToken: 'tok_live_secret_123',
      recovery_code: 'RC-9988-7766',
      personalIdentifier: 'PI-554433',
      paymentReference: 'PAYREF-1122',
      users: [
        { id: 'u1', name: 'Sample User Label', email: 'alice@example.com', phoneNumber: '+90 555 123 4567' },
      ],
      notes: 'Contact bob@example.com or +1 (415) 555-0199',
    }
    const snapshot = structuredClone(input)
    const masked = maskForLogOrAi(input) as Record<string, unknown>

    // Input must never be mutated.
    assert.deepEqual(input, snapshot)

    // Generic technical fields stay intact for schema drift reasoning.
    assert.equal(masked.id, 'ord_123')
    assert.equal(masked.order_id, 'o_999')
    assert.equal(masked.product_name, 'Widget Pro')
    assert.equal(masked.account_tier, 'enterprise')

    // Sensitive fields are redacted regardless of casing/separator.
    for (const key of [
      'customerBirthDate',
      'ClientIdentifier',
      'national-id',
      'accessToken',
      'recovery_code',
      'personalIdentifier',
      'paymentReference',
    ]) {
      assert.equal(masked[key], '[REDACTED]', `expected ${key} to be redacted`)
    }

    const users = masked.users as Array<Record<string, unknown>>
    assert.equal(users[0].id, 'u1')
    assert.equal(users[0].email, '[REDACTED]')
    assert.equal(users[0].phoneNumber, '[REDACTED]')
    assert.ok(!String(masked.notes).includes('bob@example.com'))
    assert.ok(!String(masked.notes).includes('415'))
  })

  it('supports custom JSON Pointer rules with wildcards and validates paths', () => {
    assert.equal(validateMaskPaths(['/customer/nationalId', '/users/*/customCode']).ok, true)
    assert.equal(validateMaskPaths(['relative/path']).ok, false)
    assert.equal(validateMaskPaths(['/bad path with spaces']).ok, false)
    assert.equal(validateMaskPaths('not-an-array').ok, false)

    const masked = maskForLogOrAi(
      {
        customer: { code: 'TOP-SECRET-1', tier: 'gold' },
        users: [
          { badge: 'B-100', role: 'admin' },
          { badge: 'B-200', role: 'member' },
        ],
      },
      { customPaths: ['/customer/code', '/users/*/badge'] },
    ) as { customer: Record<string, unknown>; users: Array<Record<string, unknown>> }

    assert.equal(masked.customer.code, '[REDACTED]')
    assert.equal(masked.customer.tier, 'gold')
    assert.equal(masked.users[0].badge, '[REDACTED]')
    assert.equal(masked.users[1].badge, '[REDACTED]')
    assert.equal(masked.users[0].role, 'admin')
  })

  it('redacts emails, phones, bearer tokens, db URLs, and handles circular/deep structures safely', () => {
    const text =
      'mail=a@b.co phone=+1-555-234-5678 Authorization: Bearer abcdefghijkl12345 db=postgresql://user:pass@host/db'
    const redacted = redactFreeText(text)
    assert.ok(!redacted.includes('a@b.co'))
    assert.ok(!redacted.includes('234-5678'))
    assert.ok(!redacted.includes('abcdefghijkl12345'))
    assert.ok(!redacted.includes('user:pass@host'))

    const cyclic: Record<string, unknown> = { ok: true }
    cyclic.self = cyclic
    const maskedCyclic = maskForLogOrAi(cyclic) as Record<string, unknown>
    assert.equal(maskedCyclic.self, '[CIRCULAR]')

    let deep: Record<string, unknown> = { leaf: 'secret@example.com' }
    for (let i = 0; i < 16; i += 1) deep = { child: deep }
    assert.ok(JSON.stringify(maskForLogOrAi(deep)).includes('[TRUNCATED_DEPTH]'))
  })

  it('redacts checksum-valid IBANs written with spaces in free text', () => {
    const valid = redactFreeText('Use this account: DE89 3704 0044 0532 0130 00 for settlement')
    assert.equal(valid, 'Use this account: [REDACTED_IBAN] for settlement')

    const invalid = redactFreeText('Reference: DE89 3704 0044 0532 0130 01')
    assert.ok(!invalid.includes('[REDACTED_IBAN]'))
  })

  it('redacts personal names, city/address fields, numeric phones, and checksum-valid numeric/text TCKN', () => {
    const validTckn = 10000000146
    assert.equal(isValidTckn(String(validTckn)), true)
    assert.equal(isValidTckn('10000000147'), false)

    const input = {
      firstName: 'Ada',
      lastName: 'Lovelace',
      ad: 'Deniz',
      soyad: 'Kaya',
      city: 'Istanbul',
      sehir: 'Ankara',
      adres: 'Ataturk Cd. 1',
      addressLine1: '10 Downing St',
      phone: 905321234567,
      gsm: 5321234567,
      docNo: validTckn,
      notes: `Identity ${validTckn} checked`,
      customer: { name: 'Ada Lovelace' },
      product: { name: 'Pro Plan', id: 'prod_1' },
      order_id: 'ord_42',
    }

    const masked = maskForLogOrAi(input) as Record<string, unknown>
    for (const key of [
      'firstName',
      'lastName',
      'ad',
      'soyad',
      'city',
      'sehir',
      'adres',
      'addressLine1',
      'phone',
      'gsm',
    ]) {
      assert.equal(masked[key], '[REDACTED]', `expected ${key} to be redacted`)
    }
    assert.equal(masked.docNo, '[REDACTED_TCKN]')
    assert.ok(!String(masked.notes).includes(String(validTckn)))
    assert.equal((masked.customer as Record<string, unknown>).name, '[REDACTED]')
    assert.equal((masked.product as Record<string, unknown>).name, 'Pro Plan')
    assert.equal(masked.order_id, 'ord_42')

    const sensitive = collectSensitiveValues(input)
    assert.ok(sensitive.includes('905321234567'))
    assert.ok(sensitive.includes(String(validTckn)))
  })

  it('masks person names inside arrays, Stripe billing details, cardholder names, numeric cards, and PII object keys', () => {
    const masked = maskForLogOrAi({
      customers: [{ name: 'Ada Lovelace', email: 'ada@example.com' }],
      billing_details: { name: 'Grace Hopper' },
      cardholder_name: 'Alan Turing',
      cardNum: 4111111111111111,
      'alice@example.com': 'note',
    }) as Record<string, unknown>

    assert.equal(((masked.customers as Array<Record<string, unknown>>)[0]).name, '[REDACTED]')
    assert.equal(((masked.customers as Array<Record<string, unknown>>)[0]).email, '[REDACTED]')
    assert.equal((masked.billing_details as Record<string, unknown>).name, '[REDACTED]')
    assert.equal(masked.cardholder_name, '[REDACTED]')
    assert.equal(masked.cardNum, '[REDACTED_CARD]')
    assert.equal(masked['[REDACTED_EMAIL]'], 'note')
    assert.equal(Object.hasOwn(masked, 'alice@example.com'), false)
  })

  it('handles large non-matching strings without catastrophic email regex backtracking and caps collected secrets', () => {
    const longNonEmail = 'a'.repeat(4096)
    const bigPayload: Record<string, string> = {}
    for (let i = 0; i < 240; i += 1) {
      bigPayload[`field_${i}`] = longNonEmail
    }
    const start = performance.now()
    maskForLogOrAi(bigPayload)
    const elapsedMs = performance.now() - start
    assert.ok(elapsedMs < 500, `expected fast masking without ReDoS, took ${elapsedMs.toFixed(1)}ms`)

    const manySecrets: Record<string, string> = {}
    for (let i = 0; i < 500; i += 1) {
      manySecrets[`api_key_${i}`] = `secret_value_${i}`
    }
    const collected = collectSensitiveValues(manySecrets)
    assert.ok(collected.length <= 200, `expected bounded sensitive values, got ${collected.length}`)
  })
})
