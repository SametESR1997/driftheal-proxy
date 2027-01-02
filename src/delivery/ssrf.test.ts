import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import http from 'node:http'
import https from 'node:https'
import { describe, it } from 'node:test'
import { encryptSecret, generateMasterKey } from '../crypto/secrets.ts'
import { MemoryStore } from '../store/memory.ts'
import {
  MAX_RESPONSE_BYTES,
  buildDeliveryHeaders,
  consumeDeliveryResponse,
  deliverWebhookSafely,
  isBlockedIp,
  validateTargetUrlSyntax,
  type DeliveryResponse,
} from './ssrf.ts'
import { computeBackoffMs, processSingleEvent } from './worker.ts'

async function runWithLocalServer(
  handler: http.RequestListener,
  timeoutMs = 2000,
): Promise<DeliveryResponse> {
  const server = http.createServer(handler)
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()))
  const addr = server.address()
  if (!addr || typeof addr === 'string') {
    server.close()
    throw new Error('Unexpected server address')
  }
  const start = Date.now()
  try {
    return await new Promise<DeliveryResponse>((resolve) => {
      let settled = false
      const finish = (statusCode: number | null, errorCode: string | null, completedCleanly = false) => {
        if (settled) return
        settled = true
        const ok =
          completedCleanly &&
          errorCode === null &&
          statusCode !== null &&
          statusCode >= 200 &&
          statusCode < 300
        resolve({ ok, statusCode, errorCode, durationMs: Date.now() - start })
      }
      const req = http.request(
        { host: '127.0.0.1', port: addr.port, method: 'POST', path: '/', timeout: timeoutMs },
        (res) => {
          if (res.statusCode !== undefined && res.statusCode >= 200 && res.statusCode < 300) {
            finish(res.statusCode, null, true)
            res.destroy()
            return
          }
          consumeDeliveryResponse(res, req, MAX_RESPONSE_BYTES, finish)
        },
      )
      req.on('timeout', () => {
        finish(null, 'timeout', false)
        req.destroy()
      })
      req.on('error', () => finish(null, 'network_error', false))
      req.end('{}')
    })
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()))
  }
}

function runSyntheticStream(
  statusCode: number,
  emitFn: (res: EventEmitter & { statusCode: number; complete: boolean; destroy: () => void }) => void,
): DeliveryResponse {
  const calls: DeliveryResponse[] = []
  const emitter = new EventEmitter()
  const res = Object.assign(emitter, {
    statusCode,
    complete: true,
    destroy() {
      emitter.emit('close')
    },
  })
  const req = Object.assign(new EventEmitter(), {
    destroy() {},
  })
  consumeDeliveryResponse(
    res as unknown as http.IncomingMessage,
    req as unknown as http.ClientRequest,
    MAX_RESPONSE_BYTES,
    (sc, errorCode, completedCleanly = false) => {
      const ok =
        completedCleanly && errorCode === null && sc !== null && sc >= 200 && sc < 300
      calls.push({ ok, statusCode: sc, errorCode, durationMs: 0 })
    },
  )
  emitFn(res)
  assert.equal(calls.length, 1, 'delivery must settle exactly once')
  return calls[0]
}

describe('SSRF protection', () => {
  it('blocks loopback, private, link-local, metadata, and IPv4-mapped addresses', () => {
    for (const ip of [
      '127.0.0.1',
      '10.0.0.5',
      '172.16.0.1',
      '192.168.1.10',
      '169.254.169.254',
      '100.64.0.1',
      '192.0.0.1',
      '198.51.100.1',
      '203.0.113.1',
      '::1',
      '0:0:0:0:0:0:0:1',
      'fc00::1',
      'fe80::1',
      '::ffff:127.0.0.1',
      '2002:7f00:1::',
      '::ffff:7f00:1',
      '::ffff:a9fe:a9fe',
      '::7f00:1',
      '64:ff9b::7f00:1',
    ]) {
      assert.equal(isBlockedIp(ip), true, `expected ${ip} to be blocked`)
    }
    assert.equal(isBlockedIp('93.184.216.34'), false)
    assert.equal(isBlockedIp('::ffff:5db8:d822'), false)
    assert.equal(isBlockedIp('2606:2800:220:1:248:1893:25c8:1946'), false)
  })

  it('enforces https and blocks localhost or credentials in target URLs', () => {
    assert.equal(validateTargetUrlSyntax('http://example.com/hook').ok, false)
    assert.equal(validateTargetUrlSyntax('http://example.com/hook', { allowHttpForDev: true }).ok, true)
    assert.equal(validateTargetUrlSyntax('https://localhost/hook').ok, false)
    assert.equal(validateTargetUrlSyntax('https://localhost./hook').ok, false)
    assert.equal(validateTargetUrlSyntax('https://metadata.google.internal/computeMetadata/v1').ok, false)
    assert.equal(validateTargetUrlSyntax('https://metadata.google.internal./computeMetadata/v1').ok, false)
    assert.equal(validateTargetUrlSyntax('https://[::ffff:127.0.0.1]/hook').ok, false)
    assert.equal(validateTargetUrlSyntax('https://[::ffff:169.254.169.254]/latest/meta-data').ok, false)
    assert.equal(validateTargetUrlSyntax('https://user:pass@example.com/hook').ok, false)
    assert.equal(validateTargetUrlSyntax('https://hooks.example.com/in').ok, true)
  })
})

describe('response stream handling', () => {
  it('succeeds on normal 200 and exact max-size response', async () => {
    const ok = await runWithLocalServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end('ok')
    })
    assert.equal(ok.ok, true)
    assert.equal(ok.statusCode, 200)
    assert.equal(ok.errorCode, null)

    const exact = await runWithLocalServer((_req, res) => {
      res.writeHead(200)
      res.end(Buffer.alloc(MAX_RESPONSE_BYTES, 0x61))
    })
    assert.equal(exact.ok, true)
    assert.equal(exact.statusCode, 200)
    assert.equal(exact.errorCode, null)
  })

  it('rejects 400, 500, 302 redirects, oversized error responses, and timeouts', async () => {
    const r400 = await runWithLocalServer((_req, res) => { res.writeHead(400); res.end('bad') })
    assert.deepEqual({ ok: r400.ok, sc: r400.statusCode, err: r400.errorCode }, { ok: false, sc: 400, err: 'http_400' })

    const r500 = await runWithLocalServer((_req, res) => { res.writeHead(500); res.end('err') })
    assert.deepEqual({ ok: r500.ok, sc: r500.statusCode, err: r500.errorCode }, { ok: false, sc: 500, err: 'http_500' })

    const r302 = await runWithLocalServer((_req, res) => {
      res.writeHead(302, { location: 'http://169.254.169.254/' })
      res.end()
    })
    assert.deepEqual({ ok: r302.ok, sc: r302.statusCode, err: r302.errorCode }, { ok: false, sc: 302, err: 'redirect_blocked' })

    const tooBig = await runWithLocalServer((_req, res) => {
      res.writeHead(500)
      res.end(Buffer.alloc(MAX_RESPONSE_BYTES + 1, 0x61))
    })
    assert.equal(tooBig.ok, false)
    assert.equal(tooBig.statusCode, 500)
    assert.equal(tooBig.errorCode, 'response_too_large')

    const largeSuccess = await runWithLocalServer((_req, res) => {
      res.writeHead(200)
      res.end(Buffer.alloc(MAX_RESPONSE_BYTES + 1, 0x61))
    })
    assert.equal(largeSuccess.ok, true)
    assert.equal(largeSuccess.statusCode, 200)
    assert.equal(largeSuccess.errorCode, null)

    const timedOut = await runWithLocalServer((_req, _res) => {
      // Intentionally never respond.
    }, 100)
    assert.equal(timedOut.ok, false)
    assert.equal(timedOut.errorCode, 'timeout')
  })

  it('enforces a total deadline while a destination keeps trickling response bytes', async () => {
    const originalRequest = https.request
    let stopDrip = () => {}
    const fakeRequest = new EventEmitter()
    Object.assign(fakeRequest, {
      write() {},
      end() {},
      destroy() { stopDrip() },
    })
    const response = Object.assign(new EventEmitter(), {
      statusCode: 503,
      headers: {},
      complete: false,
      destroy() { stopDrip() },
    })

    const mockedRequest = ((...args: unknown[]) => {
      const callback = args[2] as ((res: http.IncomingMessage) => void) | undefined
      if (callback) setTimeout(() => callback(response as unknown as http.IncomingMessage), 0)
      const drip = setInterval(() => response.emit('data', Buffer.from('x')), 20)
      stopDrip = () => clearInterval(drip)
      return fakeRequest as unknown as http.ClientRequest
    }) as typeof https.request
    https.request = mockedRequest
    try {
      const result = await deliverWebhookSafely({
        targetUrl: 'https://93.184.216.34/hook',
        body: new TextEncoder().encode('{}'),
        contentType: 'application/json',
        eventId: 'event-test',
        timeoutMs: 100,
      })
      assert.equal(result.ok, false)
      assert.equal(result.errorCode, 'timeout')
      assert.ok(result.durationMs < 500)
    } finally {
      stopDrip()
      https.request = originalRequest
    }
  })

  it('never reports success after stream abort, stream error, or premature close following HTTP 200', () => {
    const aborted = runSyntheticStream(200, (res) => {
      res.emit('aborted')
      res.emit('close')
    })
    assert.equal(aborted.ok, false)
    assert.equal(aborted.errorCode, 'response_aborted')

    const errored = runSyntheticStream(200, (res) => {
      res.emit('error', new Error('boom'))
      res.emit('end')
    })
    assert.equal(errored.ok, false)
    assert.equal(errored.errorCode, 'response_error')

    const closedEarly = runSyntheticStream(200, (res) => {
      res.emit('data', Buffer.from('partial'))
      res.emit('close')
    })
    assert.equal(closedEarly.ok, false)
    assert.equal(closedEarly.errorCode, 'response_closed_early')

    const incomplete = runSyntheticStream(200, (res) => {
      res.complete = false
      res.emit('end')
    })
    assert.equal(incomplete.ok, false)
    assert.equal(incomplete.errorCode, 'response_incomplete')
  })

  it('forwards allowlisted safe provider headers and never forwards auth or signature headers', async () => {
    const built = buildDeliveryHeaders({
      contentType: 'application/json',
      bodyLength: 2,
      eventId: 'evt_hdr_1',
      idempotencyKey: 'source-message-42',
      targetSecret: 'dst-secret',
      safeHeaders: {
        'x-shopify-topic': 'orders/paid\r\nX-Injected: bad',
        'x-shopify-shop-domain': 'shop.myshopify.com',
        'x-request-id': 'req_42',
        authorization: 'Bearer leak',
        cookie: 'sid=1',
        'stripe-signature': 't=1,v1=sig',
        'x-webhook-secret': 'src-secret',
      },
    })
    assert.equal(built['x-shopify-topic'], 'orders/paid X-Injected: bad')
    assert.equal(built['x-shopify-shop-domain'], 'shop.myshopify.com')
    assert.equal(built['x-request-id'], 'req_42')
    assert.equal(built['x-driftheal-event-id'], 'evt_hdr_1')
    assert.equal(built['x-idempotency-key'], 'source-message-42')
    assert.equal(built['x-driftheal-target-secret'], 'dst-secret')
    assert.equal('authorization' in built, false)
    assert.equal('cookie' in built, false)
    assert.equal('stripe-signature' in built, false)
    assert.equal('x-webhook-secret' in built, false)

    const invalidIdempotencyKey = buildDeliveryHeaders({
      contentType: 'application/json', bodyLength: 2, eventId: 'evt_hdr_2', idempotencyKey: 'bad\r\nkey',
    })
    assert.equal('x-idempotency-key' in invalidIdempotencyKey, false)

    const blocked = await deliverWebhookSafely({
      targetUrl: 'http://127.0.0.1:9999/hook',
      body: new TextEncoder().encode('{}'),
      contentType: 'application/json',
      eventId: 'evt_hdr_1',
      safeHeaders: { 'x-shopify-topic': 'orders/paid' },
      policy: { allowHttpForDev: true },
    })
    assert.equal(blocked.ok, false)
    assert.equal(blocked.errorCode, 'blocked_ip')
  })
})

describe('delivery worker retry & DLQ', () => {
  it('retries with exponential backoff and moves to dlq after max attempts', async () => {
    assert.equal(computeBackoffMs(1, 1000), 1000)
    assert.equal(computeBackoffMs(2, 1000), 2000)
    assert.equal(computeBackoffMs(3, 1000), 4000)

    const store = new MemoryStore()
    const masterKey = generateMasterKey()
    const user = await store.createUser({ email: 'a@example.com', name: 'A', passwordHash: 'x:y' })
    const endpointId = 'ep-ssrf-1'
    const endpoint = await store.createEndpoint({
      id: endpointId,
      ownerId: user.id,
      name: 'EP',
      provider: 'custom',
      targetUrl: 'https://hooks.example.com/receive',
      authType: 'shared_secret',
      authConfigEncrypted: encryptSecret(
        JSON.stringify({ type: 'shared_secret', headerName: 'x-webhook-secret', secret: 's' }),
        masterKey,
        { scope: 'endpoint', id: endpointId, ownerId: user.id, purpose: 'auth_config' },
      ),
      targetSecretEncrypted: null,
      mode: 'safe',
      goldenSchema: null,
      retentionDays: 30,
      maxBodyBytes: 1024 * 1024,
    })

    const saved = await store.saveEvent({
      endpointId: endpoint.id,
      ownerId: user.id,
      provider: 'custom',
      idempotencyKey: 'k1',
      contentType: 'application/json',
      safeHeaders: {},
      rawBody: new TextEncoder().encode('{"ok":true}'),
      rawBodySha256: 'abc',
      authMethod: 'shared_secret',
      receivedAtIso: new Date(1000).toISOString(),
    })

    const deliverFail = async () => ({ ok: false, statusCode: 503, errorCode: 'http_503', durationMs: 12 })

    const ev1 = (await store.findEventById(saved.eventId))!
    assert.equal(await processSingleEvent(ev1, { store, masterKey, maxAttempts: 2, deliver: deliverFail, nowMs: () => 2000 }), 'retrying')

    const ev2 = (await store.findEventById(saved.eventId))!
    assert.equal(await processSingleEvent(ev2, { store, masterKey, maxAttempts: 2, deliver: deliverFail, nowMs: () => 5000 }), 'dlq')

    const attempts = await store.listDeliveryAttempts(saved.eventId)
    assert.equal(attempts.length, 2)
  })
})
