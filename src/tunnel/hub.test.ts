import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { once } from 'node:events'
import { randomBytes } from 'node:crypto'
import { describe, it } from 'node:test'
import { WebSocket } from 'ws'
import { sha256Hex } from '../crypto/secrets.ts'
import { MemoryStore } from '../store/memory.ts'
import { TunnelHub } from './hub.ts'

describe('CLI WSS tunnel', () => {
  it('authenticates a scoped token and sends delivery work with correlated results', async () => {
    const store = new MemoryStore()
    const user = await store.createUser({
      email: 'tunnel@example.com', name: 'Tunnel', passwordHash: 'salt:hash',
    })
    const token = 'dhp_' + randomBytes(32).toString('base64url')
    await store.createApiToken({
      ownerId: user.id,
      tokenHash: sha256Hex(token),
      prefix: token.slice(0, 12),
      scopes: ['tunnels:open'],
      expiresAtIso: new Date(Date.now() + 86_400_000).toISOString(),
    })
    const endpoint = await store.createEndpoint({
      ownerId: user.id, name: 'Local webhook', provider: 'custom',
      targetKind: 'cli_tunnel', targetUrl: 'tunnel://cli', authType: 'shared_secret',
      authConfigEncrypted: 'encrypted', targetSecretEncrypted: null, mode: 'safe',
      goldenSchema: null, retentionDays: 30, maxBodyBytes: 1024 * 1024,
    })
    const hub = new TunnelHub(store)
    const server = createServer()
    server.on('upgrade', (request, socket, head) => {
      void hub.handleUpgrade(request, socket, head).then((handled) => {
        if (!handled) socket.destroy()
      })
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    assert.ok(address && typeof address === 'object')
    const tunnelUrl = 'ws://127.0.0.1:' + address.port + '/api/tunnels/' + endpoint.id
    const crossOrigin = new WebSocket(tunnelUrl, {
      headers: { authorization: 'Bearer ' + token },
      origin: 'https://evil.example',
    })
    const rejectedOrigin = await new Promise<number>((resolve, reject) => {
      crossOrigin.once('unexpected-response', (_request, incoming) => resolve(incoming.statusCode ?? 0))
      crossOrigin.once('open', () => reject(new Error('cross-origin tunnel unexpectedly opened')))
      crossOrigin.once('error', () => {})
    })
    assert.equal(rejectedOrigin, 403)
    const client = new WebSocket(tunnelUrl, {
      headers: { authorization: 'Bearer ' + token },
    })
    const firstMessage = once(client, 'message')
    await once(client, 'open')
    const [readyRaw] = await firstMessage
    const ready = JSON.parse(String(readyRaw)) as { type: string; endpointId: string }
    assert.equal(ready.type, 'ready')
    assert.equal(ready.endpointId, endpoint.id)

    client.on('message', (raw) => {
      const message = JSON.parse(String(raw)) as {
        type: string; requestId: string; method: string; headers: Record<string, string>; bodyBase64: string
      }
      if (message.type !== 'deliver') return
      assert.equal(message.method, 'POST')
      assert.equal(message.headers['x-driftheal-target-secret'], 'local-secret')
      assert.equal(message.headers['x-idempotency-key'], 'evt-tunnel-1')
      assert.equal(Buffer.from(message.bodyBase64, 'base64').toString(), '{"event":"tunnel"}')
      client.send(JSON.stringify({ type: 'deliver_result', requestId: message.requestId, statusCode: 204, errorCode: null }))
    })
    const result = await hub.deliver({
      endpointId: endpoint.id,
      targetKind: 'cli_tunnel',
      targetUrl: 'tunnel://cli',
      body: Buffer.from('{"event":"tunnel"}'),
      contentType: 'application/json',
      eventId: 'event-tunnel-id',
      idempotencyKey: 'evt-tunnel-1',
      targetSecret: 'local-secret',
    })
    assert.equal(result.ok, true)
    assert.equal(result.statusCode, 204)
    const closed = once(client, 'close')
    client.close()
    await closed
    hub.close()
    const serverClosed = once(server, 'close')
    server.close()
    await serverClosed
  })

  it('does not accept a token without tunnels:open scope', async () => {
    const store = new MemoryStore()
    const user = await store.createUser({
      email: 'wrong-scope@example.com', name: 'Wrong Scope', passwordHash: 'salt:hash',
    })
    const token = 'dhp_' + randomBytes(32).toString('base64url')
    await store.createApiToken({
      ownerId: user.id, tokenHash: sha256Hex(token), prefix: token.slice(0, 12),
      scopes: ['endpoints:read'], expiresAtIso: new Date(Date.now() + 86_400_000).toISOString(),
    })
    const endpoint = await store.createEndpoint({
      ownerId: user.id, name: 'Local webhook', provider: 'custom',
      targetKind: 'cli_tunnel', targetUrl: 'tunnel://cli', authType: 'shared_secret',
      authConfigEncrypted: 'encrypted', targetSecretEncrypted: null, mode: 'safe',
      goldenSchema: null, retentionDays: 30, maxBodyBytes: 1024 * 1024,
    })
    const hub = new TunnelHub(store)
    const server = createServer()
    server.on('upgrade', (request, socket, head) => { void hub.handleUpgrade(request, socket, head) })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    assert.ok(address && typeof address === 'object')
    const client = new WebSocket('ws://127.0.0.1:' + address.port + '/api/tunnels/' + endpoint.id, {
      headers: { authorization: 'Bearer ' + token },
    })
    const response = await new Promise<number>((resolve, reject) => {
      client.once('unexpected-response', (_request, incoming) => resolve(incoming.statusCode ?? 0))
      client.once('open', () => reject(new Error('unauthorized tunnel unexpectedly opened')))
      client.once('error', () => {})
    })
    assert.equal(response, 403)
    hub.close()
    const serverClosed = once(server, 'close')
    server.close()
    await serverClosed
  })

  it('keeps a tunnel alive when its heartbeat query fails temporarily', async () => {
    const store = new MemoryStore()
    const user = await store.createUser({
      email: 'heartbeat@example.com', name: 'Heartbeat', passwordHash: 'salt:hash',
    })
    const token = 'dhp_' + randomBytes(32).toString('base64url')
    await store.createApiToken({
      ownerId: user.id, tokenHash: sha256Hex(token), prefix: token.slice(0, 12),
      scopes: ['tunnels:open'], expiresAtIso: new Date(Date.now() + 86_400_000).toISOString(),
    })
    const endpoint = await store.createEndpoint({
      ownerId: user.id, name: 'Heartbeat tunnel', provider: 'custom', targetKind: 'cli_tunnel',
      targetUrl: 'tunnel://cli', authType: 'shared_secret', authConfigEncrypted: 'encrypted',
      targetSecretEncrypted: null, mode: 'safe', goldenSchema: null, retentionDays: 30,
      maxBodyBytes: 1024 * 1024,
    })
    const hub = new TunnelHub(store)
    const server = createServer()
    server.on('upgrade', (request, socket, head) => { void hub.handleUpgrade(request, socket, head) })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    assert.ok(address && typeof address === 'object')
    const client = new WebSocket(`ws://127.0.0.1:${address.port}/api/tunnels/${endpoint.id}`, {
      headers: { authorization: `Bearer ${token}` },
    })
    const readyMessage = once(client, 'message')
    await once(client, 'open')
    await readyMessage

    const seenOptions: Array<{ touchLastUsed?: boolean } | undefined> = []
    const origFind = store.findApiToken.bind(store)
    store.findApiToken = async (hash, nowIso, options) => {
      seenOptions.push(options)
      return origFind(hash, nowIso, options)
    }
    await (hub as unknown as { heartbeat(): Promise<void> }).heartbeat()
    assert.deepEqual(seenOptions, [{ touchLastUsed: false }])

    store.findApiToken = async () => { throw new Error('temporary_database_error') }
    await assert.doesNotReject(() => (hub as unknown as { heartbeat(): Promise<void> }).heartbeat())
    assert.equal(client.readyState, WebSocket.OPEN)

    const closed = once(client, 'close')
    client.close()
    await closed
    hub.close()
    const serverClosed = once(server, 'close')
    server.close()
    await serverClosed
  })

  it('rejects duplicate connections with 1013, returns tunnel_busy at pending cap, validates statusCode bounds, and expires after 60 minutes', async () => {
    const store = new MemoryStore()
    const user = await store.createUser({
      email: 'limits@example.com', name: 'Limits', passwordHash: 'salt:hash',
    })
    const token = 'dhp_' + randomBytes(32).toString('base64url')
    await store.createApiToken({
      ownerId: user.id, tokenHash: sha256Hex(token), prefix: token.slice(0, 12),
      scopes: ['tunnels:open'], expiresAtIso: new Date(Date.now() + 7_200_000).toISOString(),
    })
    const endpoint = await store.createEndpoint({
      ownerId: user.id, name: 'Limit tunnel', provider: 'custom', targetKind: 'cli_tunnel',
      targetUrl: 'tunnel://cli', authType: 'shared_secret', authConfigEncrypted: 'encrypted',
      targetSecretEncrypted: null, mode: 'safe', goldenSchema: null, retentionDays: 30,
      maxBodyBytes: 1024 * 1024,
    })

    let now = Date.now()
    const hub = new TunnelHub(store, () => now)
    const server = createServer()
    server.on('upgrade', (request, socket, head) => { void hub.handleUpgrade(request, socket, head) })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    assert.ok(address && typeof address === 'object')
    const tunnelUrl = `ws://127.0.0.1:${address.port}/api/tunnels/${endpoint.id}`

    const client = new WebSocket(tunnelUrl, { headers: { authorization: `Bearer ${token}` } })
    const readyPromise = once(client, 'message')
    await once(client, 'open')
    await readyPromise

    // 1. Duplicate connection must close with code 1013.
    const dup = new WebSocket(tunnelUrl, { headers: { authorization: `Bearer ${token}` } })
    const [dupCode] = await once(dup, 'close') as [number, Buffer]
    assert.equal(dupCode, 1013)

    // 2. Capture delivery requestIds so we can fill MAX_PENDING_DELIVERIES (20) and test statusCode bounds.
    const requestIds: string[] = []
    client.on('message', (raw) => {
      const msg = JSON.parse(String(raw)) as { type: string; requestId?: string }
      if (msg.type === 'deliver' && msg.requestId) requestIds.push(msg.requestId)
    })
    const pendingPromises = Array.from({ length: 20 }, (_, i) =>
      hub.deliver({
        endpointId: endpoint.id, targetKind: 'cli_tunnel', targetUrl: 'tunnel://cli',
        body: Buffer.from(`{"n":${i}}`), contentType: 'application/json', eventId: `evt-${i}`,
      }),
    )
    const overflow = await hub.deliver({
      endpointId: endpoint.id, targetKind: 'cli_tunnel', targetUrl: 'tunnel://cli',
      body: Buffer.from('{"n":20}'), contentType: 'application/json', eventId: 'evt-20',
    })
    assert.deepEqual(overflow, { ok: false, statusCode: null, errorCode: 'tunnel_busy', durationMs: 0 })

    // Wait for all 20 messages to arrive at client.
    while (requestIds.length < 20) {
      await new Promise((resolve) => setTimeout(resolve, 10))
    }

    // 3. Invalid status codes (99, 600, 200.5, "200") must be ignored and valid ones (100..599) accepted.
    const firstId = requestIds[0]
    for (const invalidCode of [99, 600, 200.5, '200']) {
      client.send(JSON.stringify({ type: 'deliver_result', requestId: firstId, statusCode: invalidCode, errorCode: null }))
    }
    client.send(JSON.stringify({ type: 'deliver_result', requestId: firstId, statusCode: 100, errorCode: null }))
    const firstResult = await pendingPromises[0]
    assert.equal(firstResult.statusCode, 100)
    assert.equal(firstResult.ok, false)
    assert.equal(firstResult.errorCode, 'http_100')

    client.send(JSON.stringify({ type: 'deliver_result', requestId: requestIds[1], statusCode: 302, errorCode: null }))
    const redirectResult = await pendingPromises[1]
    assert.equal(redirectResult.statusCode, 302)
    assert.equal(redirectResult.errorCode, 'redirect_blocked')

    client.send(JSON.stringify({ type: 'deliver_result', requestId: requestIds[2], statusCode: 599, errorCode: null }))
    const maxResult = await pendingPromises[2]
    assert.equal(maxResult.statusCode, 599)
    assert.equal(maxResult.errorCode, 'http_599')

    for (let i = 3; i < 20; i += 1) {
      client.send(JSON.stringify({ type: 'deliver_result', requestId: requestIds[i], statusCode: 200, errorCode: null }))
    }
    await Promise.all(pendingPromises)

    // 4. Verify the 60-minute expiry timer is armed and closes with 4008 when triggered.
    const internal = hub as unknown as {
      connections: Map<string, { expiresAtIso: string; expiresTimer: NodeJS.Timeout & { _onTimeout?: () => void } }>
    }
    const conn = internal.connections.get(endpoint.id)
    assert.ok(conn)
    assert.ok(Math.abs(Date.parse(conn.expiresAtIso) - (now + 60 * 60_000)) < 5_000)
    const closedPromise = once(client, 'close') as Promise<[number, Buffer]>
    now += 60 * 60_000
    assert.equal(typeof conn.expiresTimer._onTimeout, 'function')
    conn.expiresTimer._onTimeout!()
    const [expiredCode] = await closedPromise
    assert.equal(expiredCode, 4008)

    hub.close()
    const serverClosed = once(server, 'close')
    server.close()
    await serverClosed
  })
})
