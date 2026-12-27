import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { describe, it } from 'node:test'
import { isValidStandardWebhooksConfig, verifyEndpointRequest } from './auth.ts'

describe('Standard Webhooks verification', () => {
  it('verifies v1 over exact raw bytes and accepts an old key during rotation', () => {
    const current = Buffer.alloc(24, 3)
    const previous = Buffer.alloc(24, 7)
    const body = Buffer.from('{ "type": "invoice.paid" }')
    const id = 'msg-v1-1'
    const timestamp = '1700000000'
    const signed = Buffer.concat([Buffer.from(`${id}.${timestamp}.`), body])
    const signature = createHmac('sha256', previous).update(signed).digest('base64')
    const headers = new Headers({
      'webhook-id': id,
      'webhook-timestamp': timestamp,
      'webhook-signature': `v1,${signature}`,
    })
    const config = {
      type: 'standard_webhooks' as const,
      algorithm: 'v1' as const,
      currentKey: `whsec_${current.toString('base64')}`,
      previousKeys: [`whsec_${previous.toString('base64')}`],
    }
    assert.equal(isValidStandardWebhooksConfig(config), true)
    assert.equal(verifyEndpointRequest(config, headers, body, Number(timestamp)).ok, true)
    assert.equal(verifyEndpointRequest(config, headers, Buffer.from(body.toString() + ' '), Number(timestamp)).ok, false)
  })

  it('verifies the official v2a Ed25519 example against its configured sender endpoint ID', () => {
    const body = Buffer.from('{"type":"contact.created","timestamp":"2022-11-03T20:26:10.344522Z","data":{"id":"1f81eb52-5198-4599-803e-771906343485"}}')
    const headers = new Headers({
      'webhook-id': 'msg_2KWPBgLlAfxdpx2AI54pPJ85f4W',
      'webhook-timestamp': '1674087231',
      'webhook-signature': 'v2a,kG9XaxZjAEpKB8KeQQb5G1Xp73YH5Rf5gxoWe7cg1kYMiyspdtZXe9w+dAwKeOurAwxfqmlOG/QR4m9s37DzAg==',
    })
    const config = {
      type: 'standard_webhooks' as const,
      algorithm: 'v2a' as const,
      endpointId: 'ep_2fVZdC8Kx9TR4ZoCqHWt3NnLgRb',
      currentKey: 'whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89+oUKnkoPjx7w=',
    }
    assert.equal(isValidStandardWebhooksConfig(config), true)
    assert.equal(verifyEndpointRequest(config, headers, body, 1674087231).ok, true)
    assert.equal(verifyEndpointRequest({ ...config, endpointId: 'another-endpoint' }, headers, body, 1674087231).ok, false)
  })

  it('rejects algorithm downgrade, malformed timestamps, dotted IDs, and expired or future timestamps', () => {
    const key = Buffer.alloc(24, 1)
    const config = { type: 'standard_webhooks' as const, algorithm: 'v1' as const, currentKey: `whsec_${key.toString('base64')}` }
    const body = Buffer.from('{}')
    const headers = new Headers({
      'webhook-id': 'msg-a',
      'webhook-timestamp': '1700000000',
      'webhook-signature': 'v2a,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==',
    })
    assert.equal(verifyEndpointRequest(config, headers, body, 1700000000).ok, false)
    headers.set('webhook-signature', 'v1,not-a-signature')
    headers.set('webhook-timestamp', '1700000000junk')
    assert.equal(verifyEndpointRequest(config, headers, body, 1700000000).ok, false)
    headers.set('webhook-timestamp', '1700000000')
    headers.set('webhook-id', 'msg.with.dot')
    assert.equal(verifyEndpointRequest(config, headers, body, 1700000000).ok, false)
    headers.set('webhook-id', 'msg-a')
    assert.equal(verifyEndpointRequest(config, headers, body, 1700000301).ok, false)
    assert.equal(verifyEndpointRequest(config, headers, body, 1699999699).ok, false)

    const timestampSignature = (timestamp: string) => createHmac('sha256', key)
      .update(Buffer.concat([Buffer.from(`msg-a.${timestamp}.`), body]))
      .digest('base64')
    const validAtNow = new Headers({
      'webhook-id': 'msg-a',
      'webhook-timestamp': '1700000000',
      'webhook-signature': `v1,${timestampSignature('1700000000')}`,
    })
    assert.equal(verifyEndpointRequest(config, validAtNow, body, 1700000000).ok, true)
    for (const offset of [-301, 301]) {
      const staleTimestamp = String(1700000000 + offset)
      const staleHeaders = new Headers({
        'webhook-id': 'msg-a',
        'webhook-timestamp': staleTimestamp,
        'webhook-signature': `v1,${timestampSignature(staleTimestamp)}`,
      })
      assert.equal(verifyEndpointRequest(config, staleHeaders, body, 1700000000).ok, false)
    }
  })

  it('rejects invalid key formats and a v1 signature when v2a is configured', () => {
    assert.equal(isValidStandardWebhooksConfig({
      type: 'standard_webhooks', algorithm: 'v2a', endpointId: 'ep1', currentKey: 'whpk_AA==',
    }), false)
    assert.equal(isValidStandardWebhooksConfig({
      type: 'standard_webhooks', algorithm: 'v1', currentKey: `whsec_${Buffer.alloc(23).toString('base64')}`,
    }), false)
    const rawPublicKey = Buffer.from('uWKK13PfwqyOgrqT0OrWKcS2uVD7e89+oUKnkoPjx7w=', 'base64')
    const spkiPublicKey = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), rawPublicKey])
    assert.equal(isValidStandardWebhooksConfig({
      type: 'standard_webhooks', algorithm: 'v2a', endpointId: 'ep-spki',
      currentKey: `whpk_${spkiPublicKey.toString('base64')}`,
    }), true)
    const config = {
      type: 'standard_webhooks' as const,
      algorithm: 'v2a' as const,
      endpointId: 'ep1',
      currentKey: 'whpk_uWKK13PfwqyOgrqT0OrWKcS2uVD7e89+oUKnkoPjx7w=',
    }
    const headers = new Headers({
      'webhook-id': 'id1', 'webhook-timestamp': '1000', 'webhook-signature': 'v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
    })
    assert.equal(verifyEndpointRequest(config, headers, Buffer.from('{}'), 1000).ok, false)
  })
})
