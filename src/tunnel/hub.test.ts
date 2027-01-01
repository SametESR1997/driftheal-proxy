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
})
