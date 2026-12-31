import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { describe, it } from 'node:test'
import { handleTunnelDeliveryMessage, validateLocalTarget } from '../dist/tunnel.js'

describe('CLI tunnel forwarding', () => {
  it('only accepts an explicit loopback URL and rejects remote targets', () => {
    assert.equal(validateLocalTarget('http://127.0.0.1:8080/hooks').pathname, '/hooks')
    assert.equal(validateLocalTarget('http://localhost:8080/hooks').hostname, 'localhost')
    assert.throws(() => validateLocalTarget('https://service.example.com/hook'), /invalid_local_target/)
    assert.throws(() => validateLocalTarget('http://127.0.0.1:8080/?url=https://example.com'), /invalid_local_target/)
    assert.throws(() => validateLocalTarget('http://user:pass@localhost:8080/'), /invalid_local_target/)
  })

  it('forwards the signed payload to the configured local path and reports its status', async () => {
    let received: { path: string; body: string; eventId: string | null } | null = null
    const server = createServer((request, response) => {
      const chunks: Buffer[] = []
      request.on('data', (chunk: Buffer) => chunks.push(chunk))
      request.on('end', () => {
        received = {
          path: request.url ?? '',
          body: Buffer.concat(chunks).toString(),
          eventId: request.headers['x-driftheal-event-id']?.toString() ?? null,
        }
        response.writeHead(202)
        response.end()
      })
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    assert.ok(address && typeof address === 'object')
    const result: unknown[] = []
    const forwarded = await handleTunnelDeliveryMessage(JSON.stringify({
      type: 'deliver',
      requestId: '8c2c2f93-a454-4d2a-9cc2-b85e7e0f29e2',
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-driftheal-event-id': 'event-1' },
      bodyBase64: Buffer.from('{"event":"created"}').toString('base64'),
      eventId: 'event-1',
    }), new URL('http://127.0.0.1:' + address.port + '/hooks/orders'), (value) => result.push(value))
    assert.equal(forwarded, true)
    assert.deepEqual(received, {
      path: '/hooks/orders', body: '{"event":"created"}', eventId: 'event-1',
    })
    assert.deepEqual(result, [{
      type: 'deliver_result', requestId: '8c2c2f93-a454-4d2a-9cc2-b85e7e0f29e2',
      statusCode: 202, errorCode: null,
    }])
    const closed = once(server, 'close')
    server.close()
    await closed
  })
})
